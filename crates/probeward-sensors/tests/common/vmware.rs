//! The recorded vSphere server of `fixtures/vmware`, as a scripted web client.

use super::fixture;
use probeward_sensors::testing::FakeSoap;

pub fn vm_fixture(name: &str) -> String {
    fixture(&format!("vmware/{name}.xml"))
}

/// The server as recorded. Each request is told apart by the operation and the object it names.
pub fn esxi() -> FakeSoap {
    FakeSoap::default()
        .on(&["<RetrieveServiceContent"], &vm_fixture("service-content"))
        .on_login(&vm_fixture("login-ok"))
        .on(
            &["<CreateContainerView", "<type>HostSystem</type>"],
            &vm_fixture("view-HostSystem"),
        )
        .on(
            &["<CreateContainerView", "<type>VirtualMachine</type>"],
            &vm_fixture("view-VirtualMachine"),
        )
        .on(
            &["<CreateContainerView", "<type>Datastore</type>"],
            &vm_fixture("view-Datastore"),
        )
        .on(
            &[
                "<RetrievePropertiesEx",
                "<obj type=\"ContainerView\">",
                "<type>HostSystem",
            ],
            &vm_fixture("hosts-names"),
        )
        .on(
            &[
                "<RetrievePropertiesEx",
                "<obj type=\"ContainerView\">",
                "<type>VirtualMachine",
            ],
            &vm_fixture("vms-names"),
        )
        .on(
            &[
                "<RetrievePropertiesEx",
                "<obj type=\"ContainerView\">",
                "<type>Datastore",
            ],
            &vm_fixture("datastores-names"),
        )
        .on(
            &["<RetrievePropertiesEx", "<obj type=\"HostSystem\">ha-host"],
            &vm_fixture("host"),
        )
        .on(
            &["<RetrievePropertiesEx", "<obj type=\"VirtualMachine\">1<"],
            &vm_fixture("vm-on"),
        )
        .on(
            &["<RetrievePropertiesEx", "<obj type=\"VirtualMachine\">2<"],
            &vm_fixture("vm-off"),
        )
        .on(
            &["<RetrievePropertiesEx", "<obj type=\"Datastore\">5a1b2c3d"],
            &vm_fixture("datastore"),
        )
        .on(
            &["<RetrievePropertiesEx", "<pathSet>perfCounter"],
            &vm_fixture("perf-counters"),
        )
        .on(
            &["<QueryPerf", "<entity type=\"VirtualMachine\">1<"],
            &vm_fixture("queryperf-on"),
        )
        .on(
            &["<QueryPerf", "<entity type=\"VirtualMachine\">2<"],
            &vm_fixture("queryperf-off"),
        )
        .on(&["<Logout"], &vm_fixture("logout"))
}

/// The same server asked what discovery asks: names with a state.
pub fn esxi_for_discovery() -> FakeSoap {
    esxi()
        .over(
            &[
                "<RetrievePropertiesEx",
                "<obj type=\"ContainerView\">",
                "<pathSet>runtime.connectionState",
            ],
            &vm_fixture("hosts-discovery"),
        )
        .over(
            &[
                "<RetrievePropertiesEx",
                "<obj type=\"ContainerView\">",
                "<pathSet>summary.accessible",
            ],
            &vm_fixture("datastores-discovery"),
        )
        .over(
            &[
                "<RetrievePropertiesEx",
                "<obj type=\"ContainerView\">",
                "<pathSet>config.template",
            ],
            &vm_fixture("vms-discovery"),
        )
}
