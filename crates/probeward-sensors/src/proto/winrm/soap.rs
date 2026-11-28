//! WS-Management envelopes for WQL enumeration and parsing of what comes back.
//!
//! Only `Enumerate`, `Pull` and `Release` with the WQL filter dialect are ever built. There is
//! deliberately no `Create`, `Command` or `Invoke`: Probeward reads, it never runs anything on
//! the target.

use super::{WmiObject, WmiValue};
use crate::error::ProtoError;
use std::collections::BTreeMap;
use std::time::Duration;

const NS_SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";
const NS_ENUM: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration";
const NS_WSMAN: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
const NS_WSMAN_FAULT: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsmanfault";
const NS_XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const ACTION_ENUMERATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate";
const ACTION_PULL: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull";
const ACTION_RELEASE: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Release";
const WQL_DIALECT: &str = "http://schemas.microsoft.com/wbem/wsman/1/WQL";

/// The largest envelope the server may send back. Bounded by the response size limit too.
pub(crate) const MAX_ENVELOPE: usize = 512_000;

pub(crate) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// `PT12.500S`, the xs:duration WS-Man expects for `OperationTimeout`.
fn duration(d: Duration) -> String {
    format!("PT{}.{:03}S", d.as_secs(), d.subsec_millis())
}

/// The `ResourceURI` that selects all classes of a namespace, which is what a WQL filter
/// needs: `root/cimv2` becomes `.../wmi/root/cimv2/*`.
pub(crate) fn resource_uri(namespace: &str) -> String {
    let ns = namespace
        .trim_matches('/')
        .replace('\\', "/")
        .to_ascii_lowercase();
    format!("http://schemas.microsoft.com/wbem/wsman/1/wmi/{ns}/*")
}

fn envelope(
    to: &str,
    action: &str,
    resource: &str,
    message_id: &str,
    timeout: Duration,
    body: &str,
) -> String {
    format!(
        concat!(
            r#"<s:Envelope xmlns:s="{soap}" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" "#,
            r#"xmlns:n="{en}" xmlns:w="{wsman}" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd">"#,
            "<s:Header>",
            "<a:To>{to}</a:To>",
            r#"<w:ResourceURI s:mustUnderstand="true">{resource}</w:ResourceURI>"#,
            r#"<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>"#,
            r#"<a:Action s:mustUnderstand="true">{action}</a:Action>"#,
            r#"<w:MaxEnvelopeSize s:mustUnderstand="true">{max}</w:MaxEnvelopeSize>"#,
            "<a:MessageID>uuid:{id}</a:MessageID>",
            r#"<w:Locale xml:lang="en-US" s:mustUnderstand="false"/>"#,
            r#"<p:DataLocale xml:lang="en-US" s:mustUnderstand="false"/>"#,
            "<w:OperationTimeout>{timeout}</w:OperationTimeout>",
            "</s:Header><s:Body>{body}</s:Body></s:Envelope>"
        ),
        soap = NS_SOAP,
        en = NS_ENUM,
        wsman = NS_WSMAN,
        to = escape(to),
        resource = escape(resource),
        action = action,
        max = MAX_ENVELOPE,
        id = message_id,
        timeout = duration(timeout),
        body = body,
    )
}

pub(crate) fn enumerate(
    to: &str,
    namespace: &str,
    wql: &str,
    max_elements: usize,
    message_id: &str,
    timeout: Duration,
) -> String {
    let body = format!(
        concat!(
            "<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{max}</w:MaxElements>",
            r#"<w:Filter Dialect="{dialect}">{wql}</w:Filter></n:Enumerate>"#
        ),
        max = max_elements,
        dialect = WQL_DIALECT,
        wql = escape(wql),
    );
    envelope(
        to,
        ACTION_ENUMERATE,
        &resource_uri(namespace),
        message_id,
        timeout,
        &body,
    )
}

pub(crate) fn pull(
    to: &str,
    namespace: &str,
    context: &str,
    max_elements: usize,
    message_id: &str,
    timeout: Duration,
) -> String {
    let body = format!(
        "<n:Pull><n:EnumerationContext>{}</n:EnumerationContext><n:MaxElements>{max_elements}</n:MaxElements></n:Pull>",
        escape(context)
    );
    envelope(
        to,
        ACTION_PULL,
        &resource_uri(namespace),
        message_id,
        timeout,
        &body,
    )
}

pub(crate) fn release(
    to: &str,
    namespace: &str,
    context: &str,
    message_id: &str,
    timeout: Duration,
) -> String {
    let body = format!(
        "<n:Release><n:EnumerationContext>{}</n:EnumerationContext></n:Release>",
        escape(context)
    );
    envelope(
        to,
        ACTION_RELEASE,
        &resource_uri(namespace),
        message_id,
        timeout,
        &body,
    )
}

/// One page of an enumeration.
#[derive(Debug, PartialEq)]
pub(crate) struct Page {
    pub items: Vec<WmiObject>,
    /// Present while more items remain.
    pub context: Option<String>,
}

fn parse_xml(xml: &str) -> Result<roxmltree::Document<'_>, ProtoError> {
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 2_000_000,
        ..roxmltree::ParsingOptions::default()
    };
    roxmltree::Document::parse_with_options(xml, opts)
        .map_err(|e| ProtoError::protocol(format!("the WinRM response is not valid XML: {e}")))
}

fn body_of<'a, 'i>(doc: &'a roxmltree::Document<'i>) -> Option<roxmltree::Node<'a, 'i>> {
    doc.root_element()
        .children()
        .find(|n| n.has_tag_name((NS_SOAP, "Body")))
}

fn text_of(n: roxmltree::Node<'_, '_>) -> String {
    n.descendants()
        .filter(|d| d.is_text())
        .filter_map(|d| d.text())
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Parse an `EnumerateResponse` or `PullResponse`, or the fault in its place.
pub(crate) fn parse_page(xml: &str) -> Result<Page, ProtoError> {
    let doc = parse_xml(xml)?;
    let body =
        body_of(&doc).ok_or_else(|| ProtoError::protocol("the WinRM response has no SOAP body"))?;
    if let Some(fault) = body.children().find(|n| n.has_tag_name((NS_SOAP, "Fault"))) {
        return Err(fault_error(&parse_fault(fault)));
    }
    let resp = body
        .children()
        .find(|n| {
            n.has_tag_name((NS_ENUM, "EnumerateResponse"))
                || n.has_tag_name((NS_ENUM, "PullResponse"))
        })
        .ok_or_else(|| {
            ProtoError::protocol("the WinRM response is neither an enumeration nor a fault")
        })?;
    let mut items = Vec::new();
    let mut context = None;
    let mut ended = false;
    for child in resp.children().filter(|n| n.is_element()) {
        let name = child.tag_name().name();
        match name {
            "EnumerationContext" => {
                let t = text_of(child);
                if !t.is_empty() {
                    context = Some(t);
                }
            }
            "EndOfSequence" => ended = true,
            "Items" => {
                for item in child.children().filter(|n| n.is_element()) {
                    items.push(parse_object(item));
                }
            }
            _ => {}
        }
    }
    Ok(Page {
        items,
        context: if ended { None } else { context },
    })
}

fn parse_object(item: roxmltree::Node<'_, '_>) -> WmiObject {
    let mut props: BTreeMap<String, WmiValue> = BTreeMap::new();
    for p in item.children().filter(|n| n.is_element()) {
        let name = p.tag_name().name().to_owned();
        let nil = p
            .attribute((NS_XSI, "nil"))
            .is_some_and(|v| v == "true" || v == "1");
        let value = if nil {
            None
        } else {
            // A datetime arrives as `<p:X><cim:Datetime>...</cim:Datetime></p:X>`; an
            // embedded object would carry several children, of which only text is kept.
            Some(text_of(p))
        };
        let merged = match (props.remove(&name), value) {
            // A repeated element is an array.
            (Some(WmiValue::Text(first)), Some(v)) => WmiValue::Array(vec![first, v]),
            (Some(WmiValue::Array(mut a)), Some(v)) => {
                a.push(v);
                WmiValue::Array(a)
            }
            (Some(WmiValue::Null) | None, Some(v)) => WmiValue::Text(v),
            (Some(existing), None) => existing,
            (None, None) => WmiValue::Null,
        };
        props.insert(name, merged);
    }
    WmiObject {
        class: item.tag_name().name().to_owned(),
        props,
    }
}

/// The parts of a SOAP fault that decide how it is reported.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fault {
    pub code: String,
    pub subcode: String,
    pub reason: String,
    /// The most specific message the fault carries (`MSFT_WmiError/Message` or
    /// `WSManFault/Message`), often clearer than the reason.
    pub message: String,
    /// A Windows error number: `MSFT_WmiError/error_Code`, `WSManFault/@Code` or a
    /// provider fault code.
    pub error_code: Option<u32>,
    /// `MSFT_WmiError/CIMStatusCode` (DSP0200): 2 access denied, 3 invalid namespace,
    /// 5 invalid class, 6 not found, 12/14/15 query problems.
    pub cim_status: Option<u32>,
}

fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
}

fn parse_fault(fault: roxmltree::Node<'_, '_>) -> Fault {
    let path = |steps: &[&str]| -> Option<String> {
        let mut cur = fault;
        for step in steps {
            cur = child(cur, step)?;
        }
        Some(text_of(cur))
    };
    let mut f = Fault {
        code: path(&["Code", "Value"]).unwrap_or_default(),
        subcode: path(&["Code", "Subcode", "Value"]).unwrap_or_default(),
        reason: path(&["Reason", "Text"]).unwrap_or_default(),
        ..Fault::default()
    };
    let detail = child(fault, "Detail");
    if let Some(e) = detail.and_then(|d| child(d, "MSFT_WmiError")) {
        let field = |name: &str| child(e, name).map(text_of).filter(|t| !t.is_empty());
        f.message = field("Message")
            .or_else(|| field("error_WindowsErrorMessage"))
            .unwrap_or_default();
        f.error_code = field("error_Code").and_then(|t| parse_number(&t));
        f.cim_status = field("CIMStatusCode").and_then(|t| t.parse().ok());
    } else if let Some(w) = fault
        .descendants()
        .find(|n| n.has_tag_name((NS_WSMAN_FAULT, "WSManFault")))
    {
        f.error_code = w.attribute("Code").and_then(parse_number);
        if let Some(m) = child(w, "Message") {
            // The message may wrap a provider fault with the WMI error inside.
            f.message = m
                .descendants()
                .filter(|d| d.is_text())
                .filter_map(|d| d.text())
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if let Some(code) = m
                .descendants()
                .filter(|d| d.has_tag_name((NS_WSMAN_FAULT, "ProviderFault")))
                .find_map(|d| d.attribute("Code"))
                .and_then(parse_number)
            {
                f.error_code = Some(code);
            }
        }
    }
    if f.error_code.is_none() {
        // Some faults carry the error number only in their text.
        f.error_code = find_hex_code(&f.message).or_else(|| find_hex_code(&f.reason));
    }
    f
}

fn parse_number(t: &str) -> Option<u32> {
    let t = t.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u32>()
            .ok()
            // Some providers print HRESULTs as signed numbers.
            .or_else(|| t.parse::<i32>().ok().map(|v| v.cast_unsigned()))
    }
}

fn find_hex_code(text: &str) -> Option<u32> {
    let i = text.find("0x8")?;
    let hex: String = text[i + 2..]
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect();
    (hex.len() == 8)
        .then(|| u32::from_str_radix(&hex, 16).ok())
        .flatten()
}

const WBEM_E_ACCESS_DENIED: u32 = 0x8004_1003;
const WBEM_E_NOT_FOUND: u32 = 0x8004_1002;
const WBEM_E_INVALID_NAMESPACE: u32 = 0x8004_100E;
const WBEM_E_INVALID_CLASS: u32 = 0x8004_1010;
const WBEM_E_INVALID_PROPERTY: u32 = 0x8004_1011;
const WBEM_E_INVALID_QUERY: u32 = 0x8004_1017;
const WBEM_E_INVALID_QUERY_TYPE: u32 = 0x8004_1018;
const E_ACCESSDENIED: u32 = 0x8007_0005;
const ERROR_ACCESS_DENIED: u32 = 5;
/// WS-Man: the resource URI (for WMI, the namespace) does not exist.
const WSMAN_INVALID_RESOURCE_URI: u32 = 0x8033_8000;
/// WS-Man: the filter could not be processed. Windows sends it both for a malformed query
/// and, with a CIM status of 5 beside it, for a class that does not exist.
const WSMAN_CANNOT_PROCESS_FILTER: u32 = 0x8033_801A;
const WSMAN_UNENCRYPTED_DISABLED: u32 = 0x8033_8056;
const WSMAN_QUOTA_LIMIT: u32 = 0x8033_8029;

const CIM_ACCESS_DENIED: u32 = 2;
const CIM_INVALID_NAMESPACE: u32 = 3;
const CIM_INVALID_CLASS: u32 = 5;
const CIM_NOT_FOUND: u32 = 6;
const CIM_QUERY_LANGUAGE_NOT_SUPPORTED: u32 = 14;
const CIM_INVALID_QUERY: u32 = 15;

fn fault_text(f: &Fault) -> String {
    let main = if f.message.trim().is_empty() {
        f.reason.as_str()
    } else {
        f.message.as_str()
    };
    let mut t: String = main.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.is_empty() {
        t = format!("{} {}", f.code, f.subcode).trim().to_owned();
    }
    let t = t.trim_end_matches('.').to_owned();
    if t.chars().count() > 300 {
        return t.chars().take(300).collect::<String>() + "...";
    }
    t
}

/// Classify a fault into the failure kinds the engine knows.
pub(crate) fn fault_error(f: &Fault) -> ProtoError {
    let text = fault_text(f);
    let code = |c: u32| f.error_code == Some(c);
    let cim = |c: u32| f.cim_status == Some(c);
    let sub = f.subcode.rsplit(':').next().unwrap_or("");
    if code(WBEM_E_ACCESS_DENIED)
        || code(E_ACCESSDENIED)
        || code(ERROR_ACCESS_DENIED)
        || cim(CIM_ACCESS_DENIED)
        || sub == "AccessDenied"
    {
        return ProtoError::auth(format!(
            "access denied: {text}. The account needs Remote Enable on the WMI namespace and membership of Remote Management Users (see the WinRM setup guide)"
        ));
    }
    if code(WBEM_E_INVALID_NAMESPACE)
        || cim(CIM_INVALID_NAMESPACE)
        || (code(WSMAN_INVALID_RESOURCE_URI) && text.contains("namespace"))
    {
        return ProtoError::config(format!("the WMI namespace does not exist: {text}"));
    }
    if code(WBEM_E_INVALID_CLASS)
        || cim(CIM_INVALID_CLASS)
        || code(WBEM_E_NOT_FOUND)
        || cim(CIM_NOT_FOUND)
    {
        return ProtoError::config(format!("the WMI class does not exist: {text}"));
    }
    if code(WBEM_E_INVALID_QUERY)
        || code(WBEM_E_INVALID_QUERY_TYPE)
        || code(WBEM_E_INVALID_PROPERTY)
        || cim(CIM_INVALID_QUERY)
        || cim(CIM_QUERY_LANGUAGE_NOT_SUPPORTED)
        || code(WSMAN_CANNOT_PROCESS_FILTER)
        || sub == "CannotProcessFilter"
    {
        return ProtoError::config(format!("the WQL query was rejected: {text}"));
    }
    if code(WSMAN_INVALID_RESOURCE_URI) || sub == "DestinationUnreachable" {
        return ProtoError::config(format!("the WMI resource is not available: {text}"));
    }
    if code(WSMAN_UNENCRYPTED_DISABLED) {
        return ProtoError::protocol(format!("the server refused an unencrypted message: {text}"));
    }
    if code(WSMAN_QUOTA_LIMIT) {
        return ProtoError::protocol(format!("WinRM quota exceeded on the target: {text}"));
    }
    if sub == "TimedOut" {
        return ProtoError::timeout(format!("the WMI query timed out on the target: {text}"));
    }
    ProtoError::protocol(format!("WinRM fault: {text}"))
}

/// A fault from an XML body outside a SOAP envelope parse, for error responses that are not
/// enumerations (HTTP 500 carries the fault).
pub(crate) fn fault_from_body(xml: &str) -> Option<ProtoError> {
    let doc = parse_xml(xml).ok()?;
    let body = body_of(&doc)?;
    let fault = body
        .children()
        .find(|n| n.has_tag_name((NS_SOAP, "Fault")))?;
    Some(fault_error(&parse_fault(fault)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use probeward_model::FailureKind;

    #[test]
    fn the_envelope_escapes_the_query_and_names_the_namespace() {
        let e = enumerate(
            "http://h:5985/wsman",
            "root/CIMV2",
            "SELECT * FROM Win32_Service WHERE Name = 'a<b'",
            50,
            "00000000-0000-0000-0000-000000000001",
            Duration::from_millis(12_500),
        );
        assert!(e.contains("wmi/root/cimv2/*"));
        assert!(e.contains("Name = &apos;a&lt;b&apos;"));
        assert!(e.contains("<w:OperationTimeout>PT12.500S</w:OperationTimeout>"));
        assert!(e.contains("<w:MaxElements>50</w:MaxElements>"));
        assert!(!e.contains("Command") && !e.contains("Shell"));
    }

    #[test]
    fn classifies_faults() {
        let f = |code: Option<u32>, sub: &str| Fault {
            subcode: sub.into(),
            message: "m".into(),
            error_code: code,
            ..Fault::default()
        };
        assert_eq!(
            fault_error(&f(Some(WBEM_E_INVALID_CLASS), "")).kind,
            FailureKind::Config
        );
        assert_eq!(
            fault_error(&f(Some(WBEM_E_INVALID_NAMESPACE), "")).kind,
            FailureKind::Config
        );
        assert_eq!(
            fault_error(&f(Some(WBEM_E_ACCESS_DENIED), "")).kind,
            FailureKind::AuthFailed
        );
        assert_eq!(
            fault_error(&f(None, "w:AccessDenied")).kind,
            FailureKind::AuthFailed
        );
        assert_eq!(
            fault_error(&f(None, "w:TimedOut")).kind,
            FailureKind::Timeout
        );
        assert_eq!(
            fault_error(&f(None, "w:SomethingElse")).kind,
            FailureKind::Protocol
        );
    }

    fn recorded(name: &str) -> ProtoError {
        let path = format!("{}/fixtures/winrm/{name}", env!("CARGO_MANIFEST_DIR"));
        let xml = std::fs::read_to_string(&path).expect("fixture");
        parse_page(xml.trim()).expect_err("a fault")
    }

    #[test]
    fn classifies_the_faults_windows_really_sends() {
        let class = recorded("fault-no-such-class.xml");
        assert_eq!(class.kind, FailureKind::Config);
        assert_eq!(
            class.message,
            "the WMI class does not exist: The specified class does not exist in the given \
             namespace"
        );
        let ns = recorded("fault-no-such-namespace.xml");
        assert_eq!(ns.kind, FailureKind::Config);
        assert!(
            ns.message.starts_with("the WMI namespace does not exist:")
                && ns.message.contains("root/nosuchnamespace"),
            "{ns}"
        );
        let wql = recorded("fault-bad-wql.xml");
        assert_eq!(wql.kind, FailureKind::Config);
        assert!(
            wql.message.starts_with("the WQL query was rejected:")
                && wql.message.contains("The WQL query is invalid"),
            "{wql}"
        );
    }

    #[test]
    fn finds_a_hex_code_in_text() {
        assert_eq!(
            find_hex_code("error 0x80041010 occurred"),
            Some(WBEM_E_INVALID_CLASS)
        );
        assert_eq!(find_hex_code("no code"), None);
    }
}
