//! Wi-Fi Direct legacy access point plus native ICS, for Windows Mobile Hotspot failures.
use crate::network::{Result,Device};
use windows::{core::{Interface,GUID,IUnknown,HSTRING},Devices::WiFiDirect::{
    WiFiDirectAdvertisementPublisher as Publisher,WiFiDirectAdvertisementPublisherStatus as Status},
    Security::Credentials::PasswordCredential,Win32::{
        NetworkManagement::WindowsFirewall::*,
        System::{Com::{CoCreateInstance,CLSCTX_INPROC_SERVER},Ole::IEnumVARIANT,Variant::VARIANT}}};
use windows_sys::Win32::{NetworkManagement::IpHelper::*,Networking::WinSock::AF_INET};
use std::{net::Ipv4Addr,thread::sleep,time::Duration};

fn enable(cfg:&INetSharingConfiguration,role:SHARINGCONNECTIONTYPE,label:&str)->Result<()>{
    unsafe{
        for n in 0..3 {
            let result=cfg.EnableSharing(role);
            sleep(Duration::from_millis(650));
            if cfg.SharingEnabled()?.as_bool() && cfg.SharingConnectionType()?==role{return Ok(())}
            if let Err(error)=result {
                if n==2||error.code().0 as u32!=0x80040201 {
                    return Err(format!("ICS {label} failed {:#x}",error.code().0 as u32).into())
                }
            }
        }
        Err(format!("ICS {label} inactive").into())
    }
}
fn direct_adapter()->Option<(GUID,u32)> {
    unsafe {
        let mut table=std::ptr::null_mut();
        if GetIfTable2(&mut table)!=0 || table.is_null(){return None}
        let rows=std::slice::from_raw_parts((*table).Table.as_ptr(),(*table).NumEntries as usize);
        let result=rows.iter().find_map(|r|{
            let desc=String::from_utf16_lossy(&r.Description);
            let g=r.InterfaceGuid;
            if r.OperStatus!=1 || !desc.contains("Wi-Fi Direct") {return None;}
            // NDIS filter rows can share the physical adapter description. Only
            // accept a record with an IPv4 binding, as required by ICS.
            let mut ipv4=MIB_IPINTERFACE_ROW{Family:AF_INET,InterfaceIndex:r.InterfaceIndex,..Default::default()};
            (GetIpInterfaceEntry(&mut ipv4)==0).then_some((
                GUID::from_values(g.data1,g.data2,g.data3,g.data4),r.InterfaceIndex))
        });
        FreeMibTable(table.cast());result
    }
}

pub struct Direct {
    publisher:Publisher,
    pause:Option<crate::shared_access::Pause>,
    public:Option<INetSharingConfiguration>,
    private:Option<INetSharingConfiguration>,
    pub source:String,
    pub server:Option<crate::dhcp::Server>,
    restore:Option<INetSharingConfiguration>,
    owns_public:bool,
    owns_private:bool,
    pub index:u32,
}
impl Drop for Direct {
    fn drop(&mut self) {
        self.server.take();
        unsafe {
            for (slot,role,owned) in [(&self.private,ICSSHARINGTYPE_PRIVATE,self.owns_private),(&self.public,ICSSHARINGTYPE_PUBLIC,self.owns_public)] {
                if owned && let Some(cfg)=slot && cfg.SharingConnectionType().ok()==Some(role) {
                    let _=cfg.DisableSharing();
                }
            }
            if let Some(cfg)=self.restore.take(){
                if cfg.EnableSharing(ICSSHARINGTYPE_PUBLIC).is_ok() && let Some(p)=&self.private && !self.owns_private && !p.SharingEnabled().is_ok_and(|v|v.as_bool()) {
                    let _=p.EnableSharing(ICSSHARINGTYPE_PRIVATE);
                }
            }
        }
        let _=self.publisher.Stop();
    }
}
impl Direct {
    pub fn start(source:GUID,name:HSTRING,password:HSTRING,explicit:bool)->Result<Self>{
        // A driver may alternate between two Wi-Fi Direct virtual interfaces.
        for attempt in 0..3 {
            match Self::publish(source,&name,&password,explicit,None) {
                Err(e) if attempt<2 && e.to_string().starts_with("ICS target:")=>sleep(Duration::from_millis(1300)),
                result=>return result,
            }
        }
        unreachable!()
    }
    pub fn publish(source:GUID,name:&HSTRING,password:&HSTRING,explicit:bool,pool:Option<crate::dhcp::Pool>)->Result<Self>{
        if pool.is_some()&&!crate::port::installed(){return Err("Rust router requires Npcap.".into())}
        if direct_adapter().is_some(){return Err("Wi-Fi Direct is already in use.".into())}
        let publisher=Publisher::new()?;
        let ad=publisher.Advertisement()?;
        ad.SetIsAutonomousGroupOwnerEnabled(true)?;
        let legacy=ad.LegacySettings()?;
        legacy.SetIsEnabled(true)?;
        legacy.SetSsid(name)?;
        let cred=PasswordCredential::new()?;
        cred.SetPassword(password)?;
        legacy.SetPassphrase(&cred)?;
        let mut ap=Self{publisher,pause:None,public:None,private:None,source:String::new(),server:None,restore:None,owns_public:false,owns_private:false,index:0};
        ap.publisher.Start()?;
        for _ in 0..40 {
            sleep(Duration::from_millis(200));
            let state=ap.publisher.Status()?;
            if state==Status::Aborted {return Err("Wi-Fi Direct startup aborted.".into())}
            if state==Status::Started && let Some((id,index))=direct_adapter(){
                ap.index=index;
                sleep(Duration::from_millis(600));
                if let Some(pool)=pool{
                    sleep(Duration::from_secs(2));
                    ap.pause=crate::shared_access::Pause::offer(index)?;
                    let (server,name)=crate::dhcp::Server::start(index,id,source,pool)?;
                    ap.source=name;ap.server=Some(server);
                }else{ap.share(source,id,explicit)?;}
                return Ok(ap);
            }
        }
        Err("No active Wi-Fi Direct interface.".into())
    }
    fn share(&mut self,source:GUID,dest:GUID,explicit:bool)->Result<()> {
        unsafe {
            let mgr:INetSharingManager=CoCreateInstance(&NetSharingManager,None,CLSCTX_INPROC_SERVER)?;
            let iter:IEnumVARIANT=mgr.EnumEveryConnection()?._NewEnum()?.cast()?;
            let (mut outside,mut inside)=(None,None);
            let mut assigned=None;
            let mut actual=String::new();
            let mut row=MIB_IF_ROW2{InterfaceIndex:self.index,..Default::default()};
            if GetIfEntry2(&mut row)!=0 {return Err("Cannot identify Wi-Fi Direct adapter.".into())}
            let alias=String::from_utf16_lossy(row.Alias.split(|v|*v==0).next().unwrap_or_default());
            let mut upstream=windows_sys::core::GUID{data1:source.data1,data2:source.data2,data3:source.data3,data4:source.data4};
            let mut wan=MIB_IF_ROW2::default();
            let wan_name=if ConvertInterfaceGuidToLuid(&mut upstream,&mut wan.InterfaceLuid)==0 && GetIfEntry2(&mut wan)==0 {
                String::from_utf16_lossy(wan.Alias.split(|v|*v==0).next().unwrap_or_default())
            }else{String::new()};
            loop {
                let mut values=[VARIANT::default()];
                let mut count=0;
                iter.Next(&mut values,&mut count).ok()?;
                if count==0 {break;}
                let conn:INetConnection=match IUnknown::try_from(&values[0]) {Ok(u)=>u.cast()?,Err(_)=>windows::Win32::System::Com::IDispatch::try_from(&values[0])?.cast()?};
                let props=mgr.get_NetConnectionProps(&conn)?;
                let id=props.Guid()?.to_string();
                let cfg=mgr.get_INetSharingConfigurationForINetConnection(&conn)?;
                let key=id.trim_matches(['{','}','\0',' ']);
                let name=props.Name()?.to_string();
                let upstream=(!wan_name.is_empty() && name==wan_name)||key.eq_ignore_ascii_case(&format!("{source:?}"));
                let downstream=(!alias.is_empty() && name==alias)||key.eq_ignore_ascii_case(&format!("{dest:?}"));
                if cfg.SharingEnabled()?.as_bool(){
                    let public=cfg.SharingConnectionType()?==ICSSHARINGTYPE_PUBLIC;
                    if public {assigned=Some(cfg.clone());actual=name.clone();}
                    else if !downstream {return Err(format!("ICS target: {name}").into())}
                }
                if upstream {outside=Some(cfg);}
                else if downstream {inside=Some(cfg);}
            }
            let private=inside.ok_or("ICS cannot find Wi-Fi Direct.")?;
            self.source=wan_name;
            let public=outside.ok_or("Source not available to Windows ICS.")?;
            if assigned.is_none() && private.SharingEnabled()?.as_bool() && private.SharingConnectionType()?==ICSSHARINGTYPE_PRIVATE {
                // Standalone Wi-Fi Direct DHCP can predate the full ICS pair.
                // Only detach the private role of the interface just started.
                private.DisableSharing().map_err(|e|format!("Private reset {:#x}",e.code().0 as u32))?;
                sleep(Duration::from_millis(900));
            }
            if let Some(old)=assigned {
                if !public.SharingEnabled()?.as_bool() {
                    if !explicit {return Err(format!("ICS uses {actual}. Select a source.").into());}
                    if !private.SharingEnabled()?.as_bool() || private.SharingConnectionType()?!=ICSSHARINGTYPE_PRIVATE {
                        return Err("Unrelated sharing is already in use.".into())
                    }
                    self.private=Some(private.clone());
                    old.DisableSharing()?;
                    self.restore=Some(old);
                }else{self.source=actual;}
            }
            if !public.SharingEnabled()?.as_bool(){
                self.public=Some(public.clone());
                self.owns_public=true;
                enable(&public,ICSSHARINGTYPE_PUBLIC,"source")?;
            }
            self.public=Some(public);
            if !private.SharingEnabled()?.as_bool(){
                self.private=Some(private.clone());
                self.owns_private=self.restore.is_none();
                enable(&private,ICSSHARINGTYPE_PRIVATE,"target")?;
            }
            self.private=Some(private);
            Ok(())
        }
    }
    pub fn active(&self)->bool{
        self.publisher.Status().ok()==Some(Status::Started)
        && self.server.as_ref().map_or_else(||[(&self.private,ICSSHARINGTYPE_PRIVATE),(&self.public,ICSSHARINGTYPE_PUBLIC)].into_iter().all(|(cfg,role)|cfg.as_ref().is_some_and(|c|unsafe{c.SharingEnabled().is_ok_and(|v|v.as_bool()) && c.SharingConnectionType().ok()==Some(role)})),|server|server.running())
    }
    pub fn devices(&self)->Vec<Device>{
        if let Some(s)=&self.server{return s.devices()}
        Self::list(self.index)
    }
    pub fn current_clients()->Vec<Device>{
        direct_adapter().map(|(_,idx)|Self::list(idx)).unwrap_or_default()
    }
    fn list(index:u32)->Vec<Device>{
        unsafe{
            let mut table=std::ptr::null_mut();
            if GetIpNetTable2(AF_INET,&mut table)!=0 || table.is_null(){return vec![]}
            let rows=std::slice::from_raw_parts((*table).Table.as_ptr(),(*table).NumEntries as usize);
            let result=rows.iter().filter(|r|r.InterfaceIndex==index && r.PhysicalAddressLength==6 && (2..=5).contains(&r.State))
                .filter_map(|r|{
                    let ip=Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                    let mac=r.PhysicalAddress[..6].iter().map(|b|format!("{b:02X}")).collect::<Vec<_>>().join(":");
                    ip.is_private().then(||Device{mac,ip:ip.to_string(),rate:0})
                }).collect();
            FreeMibTable(table.cast());result
        }
    }
}
