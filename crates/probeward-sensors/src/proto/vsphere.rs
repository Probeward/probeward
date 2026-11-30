//! The vSphere Web Services API (vim25, SOAP over HTTPS at `/sdk`), as far as monitoring needs
//! it: log in, read properties of managed objects, read performance counters, log out.
//!
//! The same calls work against an ESXi host directly and against vCenter, which is why the
//! sensors need no mode for either. The requests go through [`WebClient`], so tests script the
//! answers with recorded XML and need no network.
//!
//! A session lives for one poll: it logs in, reads and logs out. The vSphere session is a cookie,
//! so nothing identifies the caller beyond it, and a poll that is cut short leaves at most one
//! idle session that the server expires by itself.

use crate::error::ProtoError;
use crate::proto::web::{WebClient, WebMethod, WebRequest, WebResponse};
use crate::sensors::web_common::{Scheme, apply_tls, pinned_get};
use probeward_model::PollTarget;
use std::collections::HashMap;
use std::time::Duration;

/// The default port of the API.
pub const DEFAULT_PORT: u16 = 443;

/// The API version sent in `SOAPAction`. Every ESXi and vCenter from 6.7 on accepts it and
/// answers with the shape the parsers here read; newer servers keep the older behaviour.
const SOAP_ACTION: &str = "\"urn:vim25/6.7.3\"";
/// Answers are read up to this size. The list of performance counters of a host is the largest.
const MAX_BODY: usize = 8 * 1024 * 1024;
/// A listing is read in pages of this many objects.
const PAGE: usize = 1000;
/// More pages than this means the inventory is not one a sensor should be reading whole.
const MAX_PAGES: usize = 50;

/// Where and how to reach the API.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub target: PollTarget,
    pub port: u16,
    pub verify_tls: bool,
    /// SHA-256 of the one certificate to accept, see [`crate::proto::pin`].
    pub tls_fingerprint: Option<String>,
    /// The limit for each single request.
    pub timeout: Duration,
}

/// What `RetrieveServiceContent` says, which needs no login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct About {
    /// For example `VMware ESXi 8.0.3 build-24677879`.
    pub full_name: String,
    /// `HostAgent` for an ESXi host, `VirtualCenter` for vCenter.
    pub api_type: String,
    pub version: String,
}

#[derive(Clone, Debug)]
struct ServiceContent {
    root_folder: String,
    property_collector: String,
    view_manager: String,
    session_manager: String,
    perf_manager: Option<String>,
    about: About,
}

/// One managed object and the properties read from it, as text. A property that is unset or
/// that the account may not read is simply absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    /// Its type, for example `HostSystem`.
    pub kind: String,
    /// Its identifier in the API (`ha-host`, `vm-12`), not its name.
    pub id: String,
    pub props: HashMap<String, String>,
}

impl Object {
    pub fn text(&self, path: &str) -> Option<&str> {
        self.props.get(path).map(String::as_str)
    }
    pub fn number(&self, path: &str) -> Option<f64> {
        self.text(path)
            .and_then(|t| t.trim().parse::<f64>().ok())
            .filter(|f| f.is_finite())
    }
    pub fn flag(&self, path: &str) -> Option<bool> {
        match self.text(path)?.trim() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        }
    }
}

/// An open session. Dropping it does not log out: call [`Session::logout`].
pub struct Session<'a> {
    web: &'a dyn WebClient,
    endpoint: Endpoint,
    content: ServiceContent,
    cookie: Option<String>,
    spent: Duration,
}

pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Control characters other than tab and line breaks are not allowed in XML 1.0.
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

fn envelope(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><soapenv:Envelope \
         xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" \
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><soapenv:Body>{body}</soapenv:Body></soapenv:Envelope>"
    )
}

async fn send(
    web: &dyn WebClient,
    endpoint: &Endpoint,
    cookie: Option<&str>,
    body: &str,
) -> Result<WebResponse, ProtoError> {
    let mut req: WebRequest = pinned_get(
        &endpoint.target,
        Scheme::Https,
        endpoint.port,
        "/sdk",
        endpoint.timeout,
        MAX_BODY,
    )?;
    apply_tls(&mut req, endpoint.verify_tls, &endpoint.tls_fingerprint);
    req.method = WebMethod::Post;
    req.headers = vec![("SOAPAction".into(), SOAP_ACTION.into())];
    if let Some(c) = cookie {
        req.headers.push(("Cookie".into(), c.to_owned()));
    }
    req.xml_body = Some(envelope(body));
    let resp = web.request(&req).await?;
    if resp.truncated {
        return Err(ProtoError::protocol(
            "the vSphere answer is unexpectedly large",
        ));
    }
    match resp.status {
        401 | 403 => Err(ProtoError::auth(format!(
            "the vSphere API answered HTTP {}: the account was refused",
            resp.status
        ))),
        404 => Err(ProtoError::protocol(
            "the server has no vSphere API at /sdk (HTTP 404): this is not an ESXi host or vCenter, \
             or the port is wrong",
        )),
        _ => Ok(resp),
    }
}

/// The body of the SOAP envelope's first element, or the fault it carries.
fn body_of<'a, 'b>(
    doc: &'a roxmltree::Document<'b>,
) -> Result<roxmltree::Node<'a, 'b>, ProtoError> {
    let body = doc
        .root_element()
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Body")
        .ok_or_else(|| ProtoError::protocol("the answer is not a SOAP envelope"))?;
    let first = body
        .children()
        .find(roxmltree::Node::is_element)
        .ok_or_else(|| ProtoError::protocol("the SOAP answer has an empty body"))?;
    if first.tag_name().name() == "Fault" {
        return Err(fault(first));
    }
    Ok(first)
}

fn child<'a, 'b>(n: roxmltree::Node<'a, 'b>, name: &str) -> Option<roxmltree::Node<'a, 'b>> {
    n.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
}

fn child_text(n: roxmltree::Node<'_, '_>, name: &str) -> Option<String> {
    child(n, name).map(|c| c.text().unwrap_or("").trim().to_owned())
}

fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// What a SOAP fault says, as the failure it is. The fault text comes from the server and never
/// contains what was sent.
fn fault(f: roxmltree::Node<'_, '_>) -> ProtoError {
    let text = child_text(f, "faultstring").unwrap_or_default();
    // The type of the fault is the name of the element inside `detail`.
    let detail = child(f, "detail")
        .and_then(|d| d.children().find(roxmltree::Node::is_element))
        .map(|d| d.tag_name().name().to_owned())
        .unwrap_or_default();
    let text = clean(&text);
    match detail.as_str() {
        "InvalidLoginFault" => {
            ProtoError::auth("vSphere refused the user name or password (InvalidLogin)")
        }
        "NoPermissionFault" => ProtoError::auth(format!(
            "the account lacks a privilege it needs on vSphere: {text}"
        )),
        "NotAuthenticatedFault" => ProtoError::auth(
            "vSphere ended the session during the poll (NotAuthenticated); the account may have \
             been disabled or the session limit reached",
        ),
        "ManagedObjectNotFoundFault" => {
            ProtoError::protocol("vSphere has no such object (ManagedObjectNotFound)")
        }
        "InvalidLocaleFault" | "InvalidRequestFault" if text.is_empty() => {
            ProtoError::protocol(format!("vSphere refused the request ({detail})"))
        }
        _ if text.is_empty() && detail.is_empty() => {
            ProtoError::protocol("vSphere answered with a fault")
        }
        _ if text.is_empty() => ProtoError::protocol(format!("vSphere fault {detail}")),
        _ => ProtoError::protocol(format!("vSphere fault: {text}")),
    }
}

fn parse(text: &str) -> Result<roxmltree::Document<'_>, ProtoError> {
    roxmltree::Document::parse(text)
        .map_err(|e| ProtoError::protocol(format!("the vSphere answer is not valid XML: {e}")))
}

fn service_content(text: &str) -> Result<ServiceContent, ProtoError> {
    let doc = parse(text)?;
    let response = body_of(&doc)?;
    let rv = child(response, "returnval").ok_or_else(|| {
        ProtoError::protocol("the answer to RetrieveServiceContent has no content")
    })?;
    let moref = |name: &str| child_text(rv, name).filter(|s| !s.is_empty());
    let about = child(rv, "about")
        .ok_or_else(|| ProtoError::protocol("the service content has no `about`"))?;
    let need = |name: &str| {
        moref(name)
            .ok_or_else(|| ProtoError::protocol(format!("the service content has no `{name}`")))
    };
    Ok(ServiceContent {
        root_folder: need("rootFolder")?,
        property_collector: need("propertyCollector")?,
        view_manager: need("viewManager")?,
        session_manager: need("sessionManager")?,
        perf_manager: moref("perfManager"),
        about: About {
            full_name: child_text(about, "fullName").unwrap_or_default(),
            api_type: child_text(about, "apiType").unwrap_or_default(),
            version: child_text(about, "version").unwrap_or_default(),
        },
    })
}

/// Ask who is there without logging in: what `RetrieveServiceContent` says about the server.
/// A server that is not a vSphere API fails with a protocol error.
pub async fn about(web: &dyn WebClient, endpoint: &Endpoint) -> Result<About, ProtoError> {
    let resp = send(web, endpoint, None, SERVICE_CONTENT).await?;
    let text = resp.text();
    Ok(service_content(&text)?.about)
}

const SERVICE_CONTENT: &str = "<RetrieveServiceContent xmlns=\"urn:vim25\">\
    <_this type=\"ServiceInstance\">ServiceInstance</_this></RetrieveServiceContent>";

impl<'a> Session<'a> {
    /// Log in. The password goes into the request body and nowhere else.
    pub async fn login(
        web: &'a dyn WebClient,
        endpoint: Endpoint,
        user: &str,
        password: &str,
    ) -> Result<Session<'a>, ProtoError> {
        if user.chars().any(char::is_control) {
            return Err(ProtoError::config(
                "the vSphere user name contains control characters",
            ));
        }
        let first = send(web, &endpoint, None, SERVICE_CONTENT).await?;
        let content = service_content(&first.text())?;
        let login = format!(
            "<Login xmlns=\"urn:vim25\"><_this type=\"SessionManager\">{}</_this>\
             <userName>{}</userName><password>{}</password></Login>",
            escape(&content.session_manager),
            escape(user),
            escape(password)
        );
        let resp = send(web, &endpoint, None, &login).await?;
        let text = resp.text();
        {
            let doc = parse(&text)?;
            body_of(&doc)?;
        }
        if !(200..300).contains(&resp.status) {
            return Err(ProtoError::protocol(format!(
                "the vSphere login answered HTTP {}",
                resp.status
            )));
        }
        // `vmware_soap_session="..."; Path=/; HttpOnly`: only the pair goes back.
        let cookie = resp
            .headers
            .iter()
            .filter(|(k, _)| k == "set-cookie")
            .filter_map(|(_, v)| v.split(';').next())
            .map(str::trim)
            .find(|c| c.starts_with("vmware_soap_session="))
            .map(str::to_owned)
            .ok_or_else(|| {
                ProtoError::protocol("vSphere accepted the login but set no session cookie")
            })?;
        let spent = first.elapsed + resp.elapsed;
        Ok(Session {
            web,
            endpoint,
            content,
            cookie: Some(cookie),
            spent,
        })
    }

    pub fn about(&self) -> &About {
        &self.content.about
    }

    /// Time the server took for every request of this session so far.
    pub fn spent(&self) -> Duration {
        self.spent
    }

    async fn call(&mut self, body: &str) -> Result<String, ProtoError> {
        let resp = send(self.web, &self.endpoint, self.cookie.as_deref(), body).await?;
        self.spent += resp.elapsed;
        let text = resp.text();
        // A fault comes with HTTP 500; read it before judging the status.
        {
            let doc = parse(&text)?;
            body_of(&doc)?;
        }
        if !(200..300).contains(&resp.status) {
            return Err(ProtoError::protocol(format!(
                "the vSphere API answered HTTP {}",
                resp.status
            )));
        }
        Ok(text)
    }

    /// Every object of a type in the inventory, with the given properties.
    ///
    /// The view that the listing needs is left for the logout to destroy.
    pub async fn list(&mut self, kind: &str, paths: &[&str]) -> Result<Vec<Object>, ProtoError> {
        let create = format!(
            "<CreateContainerView xmlns=\"urn:vim25\"><_this type=\"ViewManager\">{}</_this>\
             <container type=\"Folder\">{}</container><type>{}</type><recursive>true</recursive>\
             </CreateContainerView>",
            escape(&self.content.view_manager),
            escape(&self.content.root_folder),
            escape(kind)
        );
        let text = self.call(&create).await?;
        let view = {
            let doc = parse(&text)?;
            let response = body_of(&doc)?;
            child(response, "returnval")
                .and_then(|r| r.text())
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .ok_or_else(|| ProtoError::protocol("vSphere created no view of the inventory"))?
        };
        let spec = format!(
            "<specSet>{props}<objectSet><obj type=\"ContainerView\">{view}</obj><skip>true</skip>\
             <selectSet xsi:type=\"TraversalSpec\"><name>view</name><type>ContainerView</type>\
             <path>view</path><skip>false</skip></selectSet></objectSet></specSet>",
            props = prop_set(kind, paths),
            view = escape(&view)
        );
        self.retrieve(&spec).await
    }

    /// One object by its identifier. `None` when the server has no such object any more.
    pub async fn get(
        &mut self,
        kind: &str,
        id: &str,
        paths: &[&str],
    ) -> Result<Option<Object>, ProtoError> {
        let spec = format!(
            "<specSet>{props}<objectSet><obj type=\"{kind}\">{id}</obj><skip>false</skip></objectSet></specSet>",
            props = prop_set(kind, paths),
            kind = escape(kind),
            id = escape(id)
        );
        match self.retrieve(&spec).await {
            Ok(mut objects) => Ok(objects.pop()),
            // A moref that was deleted or never existed.
            Err(e) if e.message.contains("ManagedObjectNotFound") => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn retrieve(&mut self, spec_set: &str) -> Result<Vec<Object>, ProtoError> {
        let body = format!(
            "<RetrievePropertiesEx xmlns=\"urn:vim25\"><_this type=\"PropertyCollector\">{}</_this>\
             {spec_set}<options><maxObjects>{PAGE}</maxObjects></options></RetrievePropertiesEx>",
            escape(&self.content.property_collector)
        );
        let mut text = self.call(&body).await?;
        let mut all = Vec::new();
        for _ in 0..MAX_PAGES {
            let token = {
                let doc = parse(&text)?;
                let response = body_of(&doc)?;
                let Some(rv) = child(response, "returnval") else {
                    return Ok(all);
                };
                all.extend(
                    rv.children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "objects")
                        .filter_map(object_of),
                );
                child_text(rv, "token").filter(|t| !t.is_empty())
            };
            let Some(token) = token else { return Ok(all) };
            let more = format!(
                "<ContinueRetrievePropertiesEx xmlns=\"urn:vim25\"><_this type=\"PropertyCollector\">{}\
                 </_this><token>{}</token></ContinueRetrievePropertiesEx>",
                escape(&self.content.property_collector),
                escape(&token)
            );
            text = self.call(&more).await?;
        }
        Err(ProtoError::protocol(format!(
            "the inventory has more than {} objects of one kind; narrow what the sensor reads",
            PAGE * MAX_PAGES
        )))
    }

    /// The identifiers of the counters named `group.name.rollup` (`net.received.average`) that
    /// this server has. A name it does not have is left out of the answer.
    pub async fn counter_ids(
        &mut self,
        names: &[&str],
    ) -> Result<HashMap<String, i64>, ProtoError> {
        let pm = self
            .content
            .perf_manager
            .clone()
            .ok_or_else(|| ProtoError::protocol("this server has no performance manager"))?;
        let body = format!(
            "<RetrievePropertiesEx xmlns=\"urn:vim25\"><_this type=\"PropertyCollector\">{}</_this>\
             <specSet><propSet><type>PerformanceManager</type><all>false</all>\
             <pathSet>perfCounter</pathSet></propSet><objectSet>\
             <obj type=\"PerformanceManager\">{}</obj><skip>false</skip></objectSet></specSet>\
             <options/></RetrievePropertiesEx>",
            escape(&self.content.property_collector),
            escape(&pm)
        );
        let text = self.call(&body).await?;
        let doc = parse(&text)?;
        let mut out = HashMap::new();
        for info in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "PerfCounterInfo")
        {
            let (Some(key), Some(group), Some(name), Some(rollup)) = (
                child_text(info, "key").and_then(|k| k.parse::<i64>().ok()),
                child(info, "groupInfo").and_then(|g| child_text(g, "key")),
                child(info, "nameInfo").and_then(|g| child_text(g, "key")),
                child_text(info, "rollupType"),
            ) else {
                continue;
            };
            let full = format!("{group}.{name}.{rollup}");
            if names.contains(&full.as_str()) {
                out.insert(full, key);
            }
        }
        Ok(out)
    }

    /// The latest real-time (20 second) sample of the counters for one object, for the
    /// aggregate instance. Counters with no sample are left out; a powered-off machine has none.
    pub async fn latest_samples(
        &mut self,
        kind: &str,
        id: &str,
        counters: &[i64],
    ) -> Result<HashMap<i64, f64>, ProtoError> {
        let pm = self
            .content
            .perf_manager
            .clone()
            .ok_or_else(|| ProtoError::protocol("this server has no performance manager"))?;
        let metrics: String = counters
            .iter()
            .map(|c| {
                format!("<metricId><counterId>{c}</counterId><instance></instance></metricId>")
            })
            .collect();
        let body = format!(
            "<QueryPerf xmlns=\"urn:vim25\"><_this type=\"PerformanceManager\">{}</_this>\
             <querySpec><entity type=\"{}\">{}</entity><maxSample>1</maxSample>{metrics}\
             <intervalId>20</intervalId></querySpec></QueryPerf>",
            escape(&pm),
            escape(kind),
            escape(id)
        );
        let text = self.call(&body).await?;
        let doc = parse(&text)?;
        let response = body_of(&doc)?;
        let mut out = HashMap::new();
        for series in response
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "value")
            .filter(|n| child(*n, "id").is_some())
        {
            let Some(id) = child(series, "id") else {
                continue;
            };
            // The aggregate over the instances has an empty instance name.
            if child_text(id, "instance").is_some_and(|i| !i.is_empty()) {
                continue;
            }
            let Some(counter) = child_text(id, "counterId").and_then(|c| c.parse::<i64>().ok())
            else {
                continue;
            };
            // The last sample in the series is the newest; -1 marks one the server has not got.
            let value = series
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "value")
                .filter_map(|n| n.text().and_then(|t| t.trim().parse::<f64>().ok()))
                .next_back()
                .filter(|v| *v >= 0.0);
            if let Some(v) = value {
                out.insert(counter, v);
            }
        }
        Ok(out)
    }

    /// End the session. A failure changes nothing for the caller: the server expires idle
    /// sessions on its own.
    pub async fn logout(mut self) {
        let body = format!(
            "<Logout xmlns=\"urn:vim25\"><_this type=\"SessionManager\">{}</_this></Logout>",
            escape(&self.content.session_manager)
        );
        let _ = self.call(&body).await;
    }
}

fn prop_set(kind: &str, paths: &[&str]) -> String {
    let paths: String = paths
        .iter()
        .map(|p| format!("<pathSet>{}</pathSet>", escape(p)))
        .collect();
    format!(
        "<propSet><type>{}</type><all>false</all>{paths}</propSet>",
        escape(kind)
    )
}

fn object_of(n: roxmltree::Node<'_, '_>) -> Option<Object> {
    let obj = child(n, "obj")?;
    let kind = obj.attributes().find(|a| a.name() == "type")?.value();
    let id = obj.text()?.trim().to_owned();
    let mut props = HashMap::new();
    for set in n
        .children()
        .filter(|c| c.is_element() && c.tag_name().name() == "propSet")
    {
        let (Some(name), Some(val)) = (child_text(set, "name"), child(set, "val")) else {
            continue;
        };
        // Structures and arrays have no single text; the sensors ask for leaves.
        if val.children().any(|c| c.is_element()) {
            continue;
        }
        props.insert(name, val.text().unwrap_or("").trim().to_owned());
    }
    Some(Object {
        kind: kind.to_owned(),
        id,
        props,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_text_is_escaped() {
        assert_eq!(escape("a&b<c>\"d'"), "a&amp;b&lt;c&gt;&quot;d&apos;");
        assert_eq!(escape("p\u{1}w"), "pw");
    }

    #[test]
    fn a_fault_becomes_the_failure_it_describes() {
        let text = "<e:Envelope xmlns:e=\"x\"><e:Body><e:Fault><faultcode>ServerFaultCode</faultcode>\
            <faultstring>Cannot complete login due to an incorrect user name or password.</faultstring>\
            <detail><InvalidLoginFault xmlns=\"urn:vim25\"/></detail></e:Fault></e:Body></e:Envelope>";
        let doc = parse(text).expect("xml");
        let e = body_of(&doc).expect_err("fault");
        assert_eq!(e.kind, probeward_model::FailureKind::AuthFailed);
        assert!(!e.message.contains("password."));
    }

    #[test]
    fn a_non_xml_answer_is_a_protocol_error() {
        let e = parse("<html><body>nope").expect_err("not xml");
        assert_eq!(e.kind, probeward_model::FailureKind::Protocol);
    }

    #[test]
    fn a_doctype_is_refused() {
        assert!(parse("<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>").is_err());
    }
}
