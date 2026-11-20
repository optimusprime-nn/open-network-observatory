use super::*;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

fn soap(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <soapenv:Envelope xmlns:soapenc=\"http://schemas.xmlsoap.org/soap/encoding/\" \
         xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" \
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\
         <soapenv:Body>{body}</soapenv:Body></soapenv:Envelope>"
    )
}

const VERSIONS: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<namespaces version="1.0">
 <namespace>
  <name>urn:vim25</name>
  <version>8.0.2.0</version>
  <priorVersions><version>8.0.1.0</version><version>7.0.3.0</version></priorVersions>
 </namespace>
 <namespace><name>urn:vim2</name><version>2.5</version></namespace>
</namespaces>"#;

fn service_content() -> String {
    soap(
        r#"<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval>
<rootFolder type="Folder">group-d1</rootFolder>
<propertyCollector type="PropertyCollector">propertyCollector</propertyCollector>
<viewManager type="ViewManager">ViewManager</viewManager>
<about><name>VMware vCenter Server</name><fullName>VMware vCenter Server 8.0.2 build-22385739</fullName>
<vendor>VMware, Inc.</vendor><version>8.0.2</version><apiType>VirtualCenter</apiType></about>
<setting type="OptionManager">VpxSettings</setting>
<sessionManager type="SessionManager">SessionManager</sessionManager>
</returnval></RetrieveServiceContentResponse>"#,
    )
}

/// First page: a cluster, a connected host and a disconnected one, and the
/// distributed port groups. More follows.
fn page1() -> String {
    soap(
        r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval>
<token>page-2</token>
<objects><obj type="ClusterComputeResource">domain-c8</obj>
 <propSet><name>name</name><val xsi:type="xsd:string">Lab</val></propSet></objects>
<objects><obj type="HostSystem">host-10</obj>
 <propSet><name>config.network</name><val xsi:type="HostNetworkInfo">
  <vswitch><name>vSwitch0</name><key>key-vim.host.VirtualSwitch-vSwitch0</key><numPorts>2560</numPorts>
   <portgroup>key-vim.host.PortGroup-VM Network</portgroup>
   <pnic>key-vim.host.PhysicalNic-vmnic0</pnic></vswitch>
  <proxySwitch><dvsUuid>50 2a 8e 3c</dvsUuid><dvsName>DSwitch</dvsName><key>DvsPortset-0</key>
   <pnic>key-vim.host.PhysicalNic-vmnic1</pnic><pnic>key-vim.host.PhysicalNic-vmnic2</pnic></proxySwitch>
  <portgroup><key>key-vim.host.PortGroup-Management Network</key>
   <spec><name>Management Network</name><vlanId>0</vlanId><vswitchName>vSwitch0</vswitchName><policy></policy></spec></portgroup>
  <portgroup><key>key-vim.host.PortGroup-VM Network</key>
   <spec><name>VM Network</name><vlanId>20</vlanId><vswitchName>vSwitch0</vswitchName><policy></policy></spec></portgroup>
  <portgroup><key>key-vim.host.PortGroup-Trunk</key>
   <spec><name>Trunk</name><vlanId>4095</vlanId><vswitchName>vSwitch0</vswitchName><policy></policy></spec></portgroup>
  <pnic><key>key-vim.host.PhysicalNic-vmnic0</key><device>vmnic0</device><pci>0000:03:00.0</pci><driver>ixgben</driver><mac>ac:1f:6b:00:00:01</mac></pnic>
  <pnic><key>key-vim.host.PhysicalNic-vmnic1</key><device>vmnic1</device><pci>0000:03:00.1</pci><mac>ac:1f:6b:00:00:02</mac></pnic>
  <pnic><key>key-vim.host.PhysicalNic-vmnic2</key><device>vmnic2</device><mac>ac:1f:6b:00:00:03</mac></pnic>
  <vnic><device>vmk0</device><key>key-vim.host.VirtualNic-vmk0</key><portgroup>Management Network</portgroup>
   <spec><ip><dhcp>false</dhcp><ipAddress>192.168.2.10</ipAddress><subnetMask>255.255.255.0</subnetMask>
    <ipV6Config><ipV6Address><ipAddress>fe80::ae1f:6bff:fe00:1</ipAddress><prefixLength>64</prefixLength><origin>other</origin></ipV6Address>
    <ipV6Address><ipAddress>2001:db8::10</ipAddress><prefixLength>64</prefixLength></ipV6Address></ipV6Config></ip>
   <mac>ac:1f:6b:00:00:01</mac><mtu>1500</mtu></spec></vnic>
  <vnic><device>vmk1</device><key>key-vim.host.VirtualNic-vmk1</key><portgroup></portgroup>
   <spec><ip><dhcp>false</dhcp><ipAddress>10.10.10.10</ipAddress><subnetMask>255.255.255.0</subnetMask></ip>
   <mac>00:50:56:6a:00:01</mac>
   <distributedVirtualPort><switchUuid>50 2a 8e 3c</switchUuid><portgroupKey>dvportgroup-21</portgroupKey><portKey>12</portKey></distributedVirtualPort></spec></vnic>
 </val></propSet>
 <propSet><name>name</name><val xsi:type="xsd:string">esx1.lab.example</val></propSet>
 <propSet><name>parent</name><val type="ClusterComputeResource" xsi:type="ManagedObjectReference">domain-c8</val></propSet>
 <propSet><name>runtime.connectionState</name><val xsi:type="HostSystemConnectionState">connected</val></propSet>
</objects>
<objects><obj type="HostSystem">host-11</obj>
 <propSet><name>name</name><val xsi:type="xsd:string">192.168.2.11</val></propSet>
 <propSet><name>parent</name><val type="ClusterComputeResource" xsi:type="ManagedObjectReference">domain-c8</val></propSet>
 <propSet><name>runtime.connectionState</name><val xsi:type="HostSystemConnectionState">notResponding</val></propSet>
</objects>
<objects><obj type="DistributedVirtualPortgroup">dvportgroup-20</obj>
 <propSet><name>config.defaultPortConfig</name><val xsi:type="VMwareDVSPortSetting">
  <blocked><inherited>false</inherited><value>false</value></blocked>
  <vlan xsi:type="VmwareDistributedVirtualSwitchVlanIdSpec"><inherited>false</inherited><vlanId>30</vlanId></vlan></val></propSet>
 <propSet><name>key</name><val xsi:type="xsd:string">dvportgroup-20</val></propSet>
 <propSet><name>name</name><val xsi:type="xsd:string">Servers</val></propSet>
</objects>
<objects><obj type="DistributedVirtualPortgroup">dvportgroup-21</obj>
 <propSet><name>config.defaultPortConfig</name><val xsi:type="VMwareDVSPortSetting">
  <vlan xsi:type="VmwareDistributedVirtualSwitchTrunkVlanSpec"><inherited>false</inherited><vlanId><start>0</start><end>4094</end></vlanId></vlan></val></propSet>
 <propSet><name>key</name><val xsi:type="xsd:string">dvportgroup-21</val></propSet>
 <propSet><name>name</name><val xsi:type="xsd:string">Storage &amp; vMotion</val></propSet>
</objects>
</returnval></RetrievePropertiesExResponse>"#,
    )
}

/// Second and last page: the VMs.
fn page2() -> String {
    soap(
        r#"<ContinueRetrievePropertiesExResponse xmlns="urn:vim25"><returnval>
<objects><obj type="VirtualMachine">vm-42</obj>
 <propSet><name>config.hardware.device</name><val xsi:type="ArrayOfVirtualDevice">
  <VirtualDevice xsi:type="VirtualIDEController"><key>200</key><deviceInfo><label>IDE 0</label><summary>IDE 0</summary></deviceInfo><busNumber>0</busNumber></VirtualDevice>
  <VirtualDevice xsi:type="VirtualDisk"><key>2000</key><deviceInfo><label>Hard disk 1</label></deviceInfo><capacityInKB>16777216</capacityInKB></VirtualDevice>
  <VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><deviceInfo><label>Network adapter 1</label><summary>VM Network</summary></deviceInfo>
   <backing xsi:type="VirtualEthernetCardNetworkBackingInfo"><deviceName>VM Network</deviceName><useAutoDetect>false</useAutoDetect>
    <network type="Network">network-13</network></backing>
   <connectable><startConnected>true</startConnected><allowGuestControl>true</allowGuestControl><connected>true</connected></connectable>
   <addressType>assigned</addressType><macAddress>00:50:56:a1:00:42</macAddress></VirtualDevice>
  <VirtualDevice xsi:type="VirtualE1000e"><key>4001</key><deviceInfo><label>Network adapter 2</label><summary>DVSwitch: 50 2a 8e 3c</summary></deviceInfo>
   <backing xsi:type="VirtualEthernetCardDistributedVirtualPortBackingInfo"><port><switchUuid>50 2a 8e 3c</switchUuid><portgroupKey>dvportgroup-20</portgroupKey><portKey>8</portKey></port></backing>
   <macAddress>00:50:56:a1:01:42</macAddress></VirtualDevice>
 </val></propSet>
 <propSet><name>config.template</name><val xsi:type="xsd:boolean">false</val></propSet>
 <propSet><name>guest.net</name><val xsi:type="ArrayOfGuestNicInfo">
  <GuestNicInfo><network>VM Network</network><ipAddress>192.168.20.42</ipAddress><ipAddress>fe80::250:56ff:fea1:42</ipAddress>
   <macAddress>00:50:56:a1:00:42</macAddress><connected>true</connected><deviceConfigId>4000</deviceConfigId>
   <ipConfig><ipAddress><ipAddress>192.168.20.42</ipAddress><prefixLength>24</prefixLength><state>preferred</state></ipAddress></ipConfig></GuestNicInfo>
 </val></propSet>
 <propSet><name>name</name><val xsi:type="xsd:string">web01</val></propSet>
 <propSet><name>runtime.host</name><val type="HostSystem" xsi:type="ManagedObjectReference">host-10</val></propSet>
 <propSet><name>runtime.powerState</name><val xsi:type="VirtualMachinePowerState">poweredOn</val></propSet>
</objects>
<objects><obj type="VirtualMachine">vm-7</obj>
 <propSet><name>config.hardware.device</name><val xsi:type="ArrayOfVirtualDevice">
  <VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><deviceInfo><label>Network adapter 1</label></deviceInfo>
   <backing xsi:type="VirtualEthernetCardNetworkBackingInfo"><deviceName>Trunk</deviceName></backing>
   <macAddress>00:50:56:a1:00:07</macAddress></VirtualDevice>
 </val></propSet>
 <propSet><name>config.template</name><val xsi:type="xsd:boolean">false</val></propSet>
 <propSet><name>name</name><val xsi:type="xsd:string">router</val></propSet>
 <propSet><name>runtime.host</name><val type="HostSystem" xsi:type="ManagedObjectReference">host-10</val></propSet>
 <propSet><name>runtime.powerState</name><val xsi:type="VirtualMachinePowerState">poweredOff</val></propSet>
</objects>
<objects><obj type="VirtualMachine">vm-9</obj>
 <propSet><name>config.hardware.device</name><val xsi:type="ArrayOfVirtualDevice">
  <VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><deviceInfo><label>Network adapter 1</label></deviceInfo>
   <backing xsi:type="VirtualEthernetCardNetworkBackingInfo"><deviceName>VM Network</deviceName></backing>
   <macAddress>00:50:56:a1:00:09</macAddress></VirtualDevice>
 </val></propSet>
 <propSet><name>config.template</name><val xsi:type="xsd:boolean">true</val></propSet>
 <propSet><name>name</name><val xsi:type="xsd:string">ubuntu-template</val></propSet>
 <propSet><name>runtime.host</name><val type="HostSystem" xsi:type="ManagedObjectReference">host-10</val></propSet>
 <propSet><name>runtime.powerState</name><val xsi:type="VirtualMachinePowerState">poweredOff</val></propSet>
</objects>
<objects><obj type="VirtualMachine">vm-11</obj>
 <propSet><name>name</name><val xsi:type="xsd:string">on-the-lost-host</val></propSet>
 <propSet><name>runtime.host</name><val type="HostSystem" xsi:type="ManagedObjectReference">host-11</val></propSet>
 <propSet><name>runtime.powerState</name><val xsi:type="VirtualMachinePowerState">poweredOn</val></propSet>
</objects>
</returnval></ContinueRetrievePropertiesExResponse>"#,
    )
}

fn invalid_login() -> String {
    soap(
        r#"<soapenv:Fault><faultcode>ServerFaultCode</faultcode>
<faultstring>Cannot complete login due to an incorrect user name or password.</faultstring>
<detail><InvalidLoginFault xmlns="urn:vim25" xsi:type="InvalidLogin"></InvalidLoginFault></detail></soapenv:Fault>"#,
    )
}

fn read_both_pages() -> Raw {
    let mut raw = Raw::default();
    assert_eq!(
        parse_page(&page1(), &mut raw).unwrap().as_deref(),
        Some("page-2")
    );
    assert_eq!(parse_page(&page2(), &mut raw).unwrap(), None);
    raw
}

#[test]
fn versions_service_content_and_faults() {
    assert_eq!(parse_versions(VERSIONS).as_deref(), Some("8.0.2.0"));
    assert_eq!(parse_versions("<namespaces/>"), None);
    assert_eq!(
        parse_versions(&VERSIONS.replace("8.0.2.0", "8\"/><x")),
        None,
        "not XML"
    );
    assert_eq!(
        parse_versions(&VERSIONS.replace("8.0.2.0", "8.0; rm")),
        None,
        "only digits and dots go into the header"
    );

    let sc = parse_service_content(&service_content()).unwrap();
    assert_eq!(sc.root_folder.value, "group-d1");
    assert_eq!(sc.property_collector.ty, "PropertyCollector");
    assert_eq!(sc.session_manager.value, "SessionManager");
    assert_eq!(
        sc.product.as_deref(),
        Some("VMware vCenter Server 8.0.2 build-22385739")
    );
    assert!(parse_service_content(&soap("<x/>")).is_err());

    assert_eq!(
        fault_message(&invalid_login()).as_deref(),
        Some("the user name or password was refused")
    );
    let denied = invalid_login()
        .replace("InvalidLogin", "NoPermission")
        .replace("Cannot complete login", "Permission denied");
    assert!(fault_message(&denied).unwrap().contains("Read-only role"));
    let other = soap(
        "<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>A specified parameter was not correct: type</faultstring></soapenv:Fault>",
    );
    assert_eq!(
        fault_message(&other).as_deref(),
        Some("A specified parameter was not correct: type")
    );
    assert_eq!(fault_message("not xml"), None);
}

#[test]
fn xml_with_a_dtd_is_refused() {
    let evil =
        "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>";
    let mut raw = Raw::default();
    assert!(parse_page(evil, &mut raw).is_err());
}

#[test]
fn hosts_port_groups_and_vms() {
    let raw = read_both_pages();
    assert_eq!(raw.objects, 9);
    assert_eq!(
        raw.clusters.get("domain-c8").map(String::as_str),
        Some("Lab")
    );
    assert_eq!(raw.dvpgs["dvportgroup-20"].vlan, Some(30));
    assert!(raw.dvpgs["dvportgroup-21"].trunk);
    assert_eq!(raw.dvpgs["dvportgroup-21"].name, "Storage & vMotion");

    let (hosts, warnings) = assemble(&raw);
    assert_eq!(warnings, vec!["192.168.2.11: notResponding".to_string()]);
    assert_eq!(hosts.len(), 1);
    let h = &hosts[0];
    assert_eq!(h.platform, "vmware");
    assert_eq!(h.name, "esx1.lab.example");
    assert_eq!(h.cluster.as_deref(), Some("Lab"));
    let addrs: Vec<String> = h.addresses.iter().map(|a| a.to_string()).collect();
    assert_eq!(
        addrs,
        [
            "192.168.2.10",
            "fe80::ae1f:6bff:fe00:1",
            "2001:db8::10",
            "10.10.10.10"
        ]
    );
    let macs: Vec<String> = h.macs.iter().map(|m| m.to_string()).collect();
    assert_eq!(
        macs,
        [
            "ac:1f:6b:00:00:01",
            "ac:1f:6b:00:00:02",
            "ac:1f:6b:00:00:03",
            "00:50:56:6a:00:01"
        ],
        "physical NICs, then VMkernel NICs, each once"
    );

    let bridge = |n: &str| h.bridges.iter().find(|b| b.name == n).unwrap();
    assert_eq!(bridge("VM Network").ports, ["vmnic0"]);
    assert!(!bridge("VM Network").vlan_aware);
    assert!(bridge("Trunk").vlan_aware, "VLAN 4095 passes tags");
    assert_eq!(
        bridge("Management Network")
            .addresses
            .first()
            .map(|a| a.to_string())
            .as_deref(),
        Some("192.168.2.10")
    );
    let dv = bridge("Storage & vMotion");
    assert_eq!(dv.ports, ["vmnic1", "vmnic2"], "the NICs behind DSwitch");
    assert!(dv.vlan_aware);
    assert_eq!(dv.addresses[0].to_string(), "10.10.10.10");
    assert_eq!(bridge("Servers").ports, ["vmnic1", "vmnic2"]);

    // The template and the VM on the unreachable host are left out.
    let ids: Vec<u32> = h.guests.iter().map(|g| g.id).collect();
    assert_eq!(ids, [7, 42]);
    let web = &h.guests[1];
    assert_eq!(web.name.as_deref(), Some("web01"));
    assert!(web.running);
    assert_eq!(web.guest_type, GuestType::Vm);
    assert_eq!(web.nics.len(), 2, "disks and controllers are not NICs");
    let n1 = &web.nics[0];
    assert_eq!(n1.name, "Network adapter 1");
    assert_eq!(n1.mac.to_string(), "00:50:56:a1:00:42");
    assert_eq!(n1.bridge.as_deref(), Some("VM Network"));
    assert_eq!(n1.vlan, Some(20));
    let a: Vec<String> = n1.addresses.iter().map(|a| a.to_string()).collect();
    assert_eq!(a, ["192.168.20.42", "fe80::250:56ff:fea1:42"]);
    let n2 = &web.nics[1];
    assert_eq!(n2.bridge.as_deref(), Some("Servers"));
    assert_eq!(n2.vlan, Some(30));
    assert!(n2.addresses.is_empty());

    let router = &h.guests[0];
    assert!(!router.running);
    assert_eq!(router.nics[0].bridge.as_deref(), Some("Trunk"));
    assert_eq!(router.nics[0].vlan, None, "a trunk has no single VLAN");
}

#[test]
fn guest_numbers_and_odd_answers() {
    assert_eq!(guest_number("vm-123"), 123);
    assert_eq!(guest_number("17"), 17);
    let odd = guest_number("vm-abc");
    assert_eq!(odd, guest_number("vm-abc"), "stable");
    assert!(odd <= 0x7fff_ffff);

    // An empty inventory, and objects without the properties asked for.
    let mut raw = Raw::default();
    let empty =
        soap("<RetrievePropertiesExResponse xmlns=\"urn:vim25\"></RetrievePropertiesExResponse>");
    assert_eq!(parse_page(&empty, &mut raw).unwrap(), None);
    let bare = soap(
        "<RetrievePropertiesExResponse xmlns=\"urn:vim25\"><returnval>\
         <objects><obj type=\"HostSystem\">ha-host</obj></objects>\
         <objects><obj type=\"VirtualMachine\">5</obj>\
          <propSet><name>runtime.host</name><val type=\"HostSystem\" xsi:type=\"ManagedObjectReference\">ha-host</val></propSet>\
          <propSet><name>config.hardware.device</name><val xsi:type=\"ArrayOfVirtualDevice\">\
           <VirtualDevice xsi:type=\"VirtualVmxnet3\"><key>4000</key><macAddress>ff:ff:ff:ff:ff:ff</macAddress></VirtualDevice>\
           <VirtualDevice xsi:type=\"VirtualVmxnet3\"><key>4001</key><macAddress>00:0c:29:00:00:05</macAddress></VirtualDevice>\
          </val></propSet></objects>\
         </returnval></RetrievePropertiesExResponse>",
    );
    parse_page(&bare, &mut raw).unwrap();
    let (hosts, warnings) = assemble(&raw);
    assert!(warnings.is_empty(), "no state reported is not a problem");
    assert_eq!(hosts[0].name, "ha-host");
    let g = &hosts[0].guests[0];
    assert_eq!(g.id, 5);
    assert_eq!(g.nics.len(), 1, "a broadcast MAC is not a NIC");
    assert_eq!(g.nics[0].name, "nic 1");
    assert_eq!(g.nics[0].bridge, None);
}

// ---------- a fake vSphere API on loopback ----------

struct Request {
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn read_request(r: &mut BufReader<std::net::TcpStream>) -> Option<Request> {
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let path = line.split_whitespace().nth(1)?.to_string();
    let mut headers = Vec::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).ok()?;
        let l = l.trim_end();
        if l.is_empty() {
            break;
        }
        let (k, v) = l.split_once(':')?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let len: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    std::io::Read::read_exact(r, &mut body).ok()?;
    Some(Request {
        path,
        headers,
        body: String::from_utf8(body).ok()?,
    })
}

/// Serve `n` requests, answering like a vCenter; returns what was asked.
fn fake_vcenter(password: &'static str) -> (String, thread::JoinHandle<Vec<Request>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let h = thread::spawn(move || {
        let mut seen = Vec::new();
        for s in l.incoming() {
            let Ok(s) = s else { break };
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let Some(req) = read_request(&mut r) else {
                continue;
            };
            let cookie = req
                .headers
                .iter()
                .any(|(k, v)| k == "cookie" && v == "vmware_soap_session=\"52ab\"");
            let b = &req.body;
            let (status, extra, body) = if req.path == "/sdk/vimServiceVersions.xml" {
                (200, "", VERSIONS.to_string())
            } else if b.contains("<RetrieveServiceContent>") {
                (200, "", service_content())
            } else if b.contains("<Login>") {
                if b.contains(&format!("<password>{}</password>", esc(password))) {
                    (
                        200,
                        "Set-Cookie: vmware_soap_session=\"52ab\"; Path=/; HttpOnly; Secure;\r\n",
                        soap(
                            "<LoginResponse xmlns=\"urn:vim25\"><returnval><key>52ab</key></returnval></LoginResponse>",
                        ),
                    )
                } else {
                    (500, "", invalid_login())
                }
            } else if !cookie {
                (
                    500,
                    "",
                    soap(
                        "<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>The session is not authenticated.</faultstring>\
                         <detail><NotAuthenticatedFault xmlns=\"urn:vim25\" xsi:type=\"NotAuthenticated\"></NotAuthenticatedFault></detail></soapenv:Fault>",
                    ),
                )
            } else if b.contains("<CreateContainerView>") {
                (
                    200,
                    "",
                    soap(
                        "<CreateContainerViewResponse xmlns=\"urn:vim25\"><returnval type=\"ContainerView\">session[52ab]52cd</returnval></CreateContainerViewResponse>",
                    ),
                )
            } else if b.contains("<RetrievePropertiesEx>") {
                (200, "", page1())
            } else if b.contains("<ContinueRetrievePropertiesEx>") {
                (200, "", page2())
            } else if b.contains("<Logout>") {
                (
                    200,
                    "",
                    soap("<LogoutResponse xmlns=\"urn:vim25\"></LogoutResponse>"),
                )
            } else {
                (
                    500,
                    "",
                    soap("<soapenv:Fault><faultstring>unknown</faultstring></soapenv:Fault>"),
                )
            };
            let mut s = r.into_inner();
            let _ = write!(
                s,
                "HTTP/1.1 {status} X\r\nContent-Type: text/xml; charset=utf-8\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let done =
                req.body.contains("<Logout>") || (req.body.contains("<Login>") && status != 200);
            seen.push(req);
            if done {
                break;
            }
        }
        seen
    });
    (url, h)
}

fn server(url: &str, password: &str) -> VmwareServer {
    VmwareServer {
        url: url.into(),
        username: "ono@vsphere.local".into(),
        password: password.into(),
        ..Default::default()
    }
}

#[test]
fn reads_a_vcenter_over_one_session() {
    let (url, h) = fake_vcenter("p<w&d");
    let found = read_server(&server(&url, "p<w&d"), Duration::from_secs(5)).unwrap();
    let seen = h.join().unwrap();
    assert_eq!(
        found.product.as_deref(),
        Some("VMware vCenter Server 8.0.2 build-22385739")
    );
    assert_eq!(found.hosts.len(), 1);
    assert_eq!(found.hosts[0].guests.len(), 2);
    assert_eq!(found.warnings.len(), 1);

    let ops: Vec<&str> = seen
        .iter()
        .map(|r| {
            if r.path.ends_with(".xml") {
                "versions"
            } else {
                [
                    "RetrieveServiceContent",
                    "Login",
                    "CreateContainerView",
                    "ContinueRetrievePropertiesEx",
                    "RetrievePropertiesEx",
                    "Logout",
                ]
                .into_iter()
                .find(|op| r.body.contains(&format!("<{op}>")))
                .unwrap_or("?")
            }
        })
        .collect();
    assert_eq!(
        ops,
        [
            "versions",
            "RetrieveServiceContent",
            "Login",
            "CreateContainerView",
            "RetrievePropertiesEx",
            "ContinueRetrievePropertiesEx",
            "Logout"
        ]
    );
    let soap_action = seen[1]
        .headers
        .iter()
        .find(|(k, _)| k == "soapaction")
        .map(|(_, v)| v.as_str());
    assert_eq!(
        soap_action,
        Some("\"urn:vim25/8.0.2.0\""),
        "the newest version listed"
    );
    assert!(
        seen[2].body.contains("<password>p&lt;w&amp;d</password>"),
        "the password is escaped: {}",
        seen[2].body
    );
    assert!(
        seen[4]
            .body
            .contains("<obj type=\"ContainerView\">session[52ab]52cd</obj>")
    );
    assert!(seen[5].body.contains("<token>page-2</token>"));
}

#[test]
fn a_refused_password_and_missing_settings() {
    let (url, h) = fake_vcenter("right");
    let e = read_server(&server(&url, "wrong"), Duration::from_secs(5)).unwrap_err();
    assert_eq!(e, "the user name or password was refused");
    h.join().unwrap();

    let mut s = server("http://127.0.0.1:9", "");
    assert!(
        read_server(&s, Duration::from_secs(1))
            .unwrap_err()
            .contains("no password")
    );
    s.username.clear();
    assert!(
        read_server(&s, Duration::from_secs(1))
            .unwrap_err()
            .contains("no user name")
    );
}
