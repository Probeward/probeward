//! The COM side of native WMI, through the `wmi` crate. Everything here runs on threads started
//! by [`super::on_thread`]; a `WMIConnection` never leaves the thread that made it.

use super::{Identity, Plan, Slot, Threads, classify_hresult, is_local, on_thread, plan};
use crate::error::ProtoError;
use crate::proto::icmp::PingRequest;
use crate::proto::winrm::{MAX_OBJECTS, QueryResults, WinrmTarget, WmiObject, WmiValue, WqlQuery};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use wmi::{Variant, WMIConnection, WMIError};

fn wmi_error(e: WMIError, server: &str) -> ProtoError {
    match e {
        // HRESULTs are reported as signed numbers; the operator looks them up unsigned.
        WMIError::HResultError { hres } => classify_hresult(hres as u32, server),
        other => ProtoError::protocol(format!("WMI on {server}: {other}")),
    }
}

fn connect(plan: &Plan, namespace: &str) -> Result<WMIConnection, ProtoError> {
    let path = plan.namespace_path(namespace);
    let server = plan.server.as_deref().unwrap_or("this machine");
    let r = match (&plan.server, &plan.identity) {
        (None, _) => WMIConnection::with_namespace_path(&path),
        (Some(s), Identity::Service) => WMIConnection::with_credentials_and_namespace(
            s,
            &namespace.trim_matches('/').replace('/', "\\"),
            None,
            None,
            None,
        ),
        (
            Some(s),
            Identity::Account {
                user,
                password,
                authority,
            },
        ) => WMIConnection::with_credentials_and_namespace(
            s,
            &namespace.trim_matches('/').replace('/', "\\"),
            Some(user),
            Some(password),
            authority.as_deref(),
        ),
    };
    r.map_err(|e| wmi_error(e, server))
}

/// A property value in the text form WS-Management uses, so the sensors read both the same.
fn text(v: &Variant) -> Option<String> {
    Some(match v {
        Variant::Empty | Variant::Null | Variant::Unknown(_) | Variant::Object(_) => return None,
        Variant::String(s) => s.clone(),
        Variant::I1(n) => n.to_string(),
        Variant::I2(n) => n.to_string(),
        Variant::I4(n) => n.to_string(),
        Variant::I8(n) => n.to_string(),
        Variant::UI1(n) => n.to_string(),
        Variant::UI2(n) => n.to_string(),
        Variant::UI4(n) => n.to_string(),
        Variant::UI8(n) => n.to_string(),
        Variant::R4(n) => n.to_string(),
        Variant::R8(n) => n.to_string(),
        Variant::Bool(b) => b.to_string(),
        Variant::Array(_) => return None,
    })
}

fn value(v: &Variant) -> WmiValue {
    match v {
        Variant::Array(items) => {
            WmiValue::Array(items.iter().map(|i| text(i).unwrap_or_default()).collect())
        }
        other => text(other).map_or(WmiValue::Null, WmiValue::Text),
    }
}

fn run_query(
    conn: &WMIConnection,
    q: &WqlQuery,
    server: &str,
) -> Result<Vec<WmiObject>, ProtoError> {
    let limit = q.limit.unwrap_or(MAX_OBJECTS).min(MAX_OBJECTS);
    let mut out = Vec::new();
    for item in conn.exec_query(&q.wql).map_err(|e| wmi_error(e, server))? {
        if out.len() >= limit {
            break;
        }
        let obj = item.map_err(|e| wmi_error(e, server))?;
        let class = obj.class().unwrap_or_default();
        let mut props = BTreeMap::new();
        for name in obj.list_properties().map_err(|e| wmi_error(e, server))? {
            let v = obj
                .get_property(&name)
                .map_or(WmiValue::Null, |v| value(&v));
            props.insert(name, v);
        }
        out.push(WmiObject { class, props });
    }
    Ok(out)
}

fn batch(plan: &Plan, queries: &[WqlQuery]) -> Result<QueryResults, ProtoError> {
    let server = plan.server.clone().unwrap_or_else(|| "this machine".into());
    let mut conns: HashMap<String, WMIConnection> = HashMap::new();
    let mut results = Vec::with_capacity(queries.len());
    for q in queries {
        let ns = q.namespace.to_ascii_lowercase();
        if !conns.contains_key(&ns) {
            // A failure to reach the machine or log in fails the whole batch, as with WinRM.
            let c = connect(plan, &q.namespace)?;
            conns.insert(ns.clone(), c);
        }
        let Some(conn) = conns.get(&ns) else {
            results.push(Err(ProtoError::internal("the WMI connection went missing")));
            continue;
        };
        results.push(run_query(conn, q, &server));
    }
    Ok(results)
}

fn computer_name() -> Option<String> {
    std::env::var("COMPUTERNAME").ok().filter(|n| !n.is_empty())
}

pub(super) async fn query(
    threads: &Arc<Threads>,
    target: &WinrmTarget,
    queries: &[WqlQuery],
) -> Result<QueryResults, ProtoError> {
    let local = is_local(target, computer_name().as_deref());
    let plan = plan(target, local)?;
    let slot: Slot = threads.take(&plan.target_key())?;
    let what = format!(
        "WMI on {}",
        plan.server.as_deref().unwrap_or("this machine")
    );
    let queries = queries.to_vec();
    on_thread(slot, target.timeout, what, move || batch(&plan, &queries)).await
}

pub(super) async fn ping(
    threads: &Arc<Threads>,
    req: &PingRequest,
) -> Result<Vec<Option<Duration>>, ProtoError> {
    let local = Plan {
        server: None,
        identity: Identity::Service,
    };
    let mut tasks = Vec::with_capacity(usize::from(req.count));
    for i in 0..req.count {
        let delay = req.spacing * u32::from(i);
        let wql = super::ping_wql(req.addr, req.reply_timeout, req.payload_size);
        let addr = req.addr;
        let local = local.clone();
        // Win32_PingStatus waits for the reply itself; allow it that plus a margin for WMI.
        let guard = req.reply_timeout + Duration::from_secs(5);
        let threads = threads.clone();
        tasks.push(async move {
            tokio::time::sleep(delay).await;
            let slot = threads.take(&format!("ping {addr}"))?;
            on_thread(
                slot,
                guard,
                format!("the echo request to {addr}"),
                move || {
                    let conn = connect(&local, "root/cimv2")?;
                    let rows = run_query(&conn, &WqlQuery::cimv2(wql).limit(1), "this machine")?;
                    let row = rows.first();
                    super::ping_reply(
                        addr,
                        row.and_then(|r| r.u64("StatusCode")),
                        row.and_then(|r| r.u64("ResponseTime")),
                    )
                },
            )
            .await
        });
    }
    let results = futures::future::join_all(tasks).await;
    let mut out = Vec::with_capacity(results.len());
    let mut first_error = None;
    for r in results {
        match r {
            Ok(rtt) => out.push(rtt),
            Err(e) => {
                first_error.get_or_insert(e);
                out.push(None);
            }
        }
    }
    match first_error {
        Some(e) if out.iter().all(Option::is_none) => Err(e),
        _ => Ok(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_read_like_wsman_text() {
        assert_eq!(value(&Variant::Bool(true)), WmiValue::Text("true".into()));
        assert_eq!(
            value(&Variant::UI8(18_446_744_073_709_551_615)).clone(),
            WmiValue::Text("18446744073709551615".into())
        );
        assert_eq!(value(&Variant::Null), WmiValue::Null);
        assert_eq!(
            value(&Variant::Array(vec![
                Variant::String("a".into()),
                Variant::UI4(2)
            ])),
            WmiValue::Array(vec!["a".into(), "2".into()])
        );
    }

    /// Runs only on Windows: the local WMI service answers a query this probe's sensors use.
    #[tokio::test]
    async fn the_local_machine_answers_over_com() {
        let threads = Arc::new(Threads::new(8, 4));
        let t = WinrmTarget {
            addr: "127.0.0.1:5985".parse().expect("addr"),
            host: None,
            https: false,
            accept_self_signed: false,
            credential: probeward_model::Credential::Windows {
                username: String::new(),
                password: String::new(),
                domain: None,
                realm: None,
                kdc: None,
                auth: probeward_model::WindowsAuth::ServiceAccount,
                tls_accept_self_signed: false,
            },
            timeout: Duration::from_secs(30),
        };
        let r = query(
            &threads,
            &t,
            &[WqlQuery::cimv2(
                "SELECT LastBootUpTime,LocalDateTime FROM Win32_OperatingSystem",
            )],
        )
        .await
        .expect("batch");
        let os = r[0].as_ref().expect("query");
        assert_eq!(os.len(), 1);
        assert!(os[0].text("LastBootUpTime").is_some(), "{os:?}");
    }

    /// Live, on Windows only: DCOM to `PROBEWARD_TEST_WMI_HOST` with the account in
    /// `PROBEWARD_TEST_WMI_USER` (`DOMAIN\user` or `user`) and `PROBEWARD_TEST_WMI_PASSWORD`.
    /// Skipped when they are not set. The plan is built as for another machine even when the
    /// address is this one, so the DCOM path itself is what runs.
    #[tokio::test]
    async fn a_remote_machine_answers_over_dcom_with_a_credential() {
        let (Ok(host), Ok(user), Ok(password)) = (
            std::env::var("PROBEWARD_TEST_WMI_HOST"),
            std::env::var("PROBEWARD_TEST_WMI_USER"),
            std::env::var("PROBEWARD_TEST_WMI_PASSWORD"),
        ) else {
            eprintln!("PROBEWARD_TEST_WMI_HOST, _USER and _PASSWORD are not set; skipped");
            return;
        };
        let t = WinrmTarget {
            addr: std::net::SocketAddr::new(host.parse().expect("an IP address"), 135),
            host: None,
            https: false,
            accept_self_signed: false,
            credential: probeward_model::Credential::Windows {
                username: user,
                password,
                domain: None,
                realm: None,
                kdc: None,
                auth: probeward_model::WindowsAuth::Ntlm,
                tls_accept_self_signed: false,
            },
            timeout: Duration::from_secs(30),
        };
        let p = super::super::plan(&t, false).expect("plan");
        let r = tokio::task::spawn_blocking(move || {
            batch(
                &p,
                &[WqlQuery::cimv2(
                    "SELECT LastBootUpTime,LocalDateTime FROM Win32_OperatingSystem",
                )],
            )
        })
        .await
        .expect("thread");
        let r = r.expect("connect and log in");
        let os = r[0].as_ref().expect("query");
        assert!(os[0].text("LastBootUpTime").is_some(), "{os:?}");
    }
}
