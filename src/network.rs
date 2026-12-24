use std::{net::Ipv4Addr, time::Duration, collections::HashMap};
use windows::{Networking::{Connectivity::NetworkInformation,NetworkOperators::{
    NetworkOperatorTetheringManager as Manager,TetheringWiFiBand as Band,
    TetheringOperationStatus as Status,TetheringOperationalState as State}},
    Win32::System::WinRT::{RoInitialize,RO_INIT_MULTITHREADED},core::HSTRING};
use crate::rules::Rule;
pub type Result<T> = std::result::Result<T,Box<dyn std::error::Error>>;
pub fn init()->Result<()> {
    unsafe { RoInitialize(RO_INIT_MULTITHREADED)?; }
    Ok(())
}
pub enum Command {
    Quit,Start(String,Option<crate::dhcp::Pool>),Power(bool), Save(String,String,i32), Policy(String,String,i32)
}
#[derive(Clone,PartialEq,Debug)]
pub struct Device {
    pub mac:String, pub ip:String, pub rate:i32,
}
pub struct Snapshot {
    pub details:String,pub source:String,pub direct:bool,pub on:bool,pub ready:bool,pub name:String,pub pass:String,pub band:i32,pub devices:Vec<Device>,
}
pub struct Engine {
    manager:Manager,
    direct:Option<crate::direct::Direct>,
    rules:HashMap<String,(Ipv4Addr,i32,Rule)>
}
impl Engine {
    pub fn connect()->Result<Self> {
        let profile=NetworkInformation::GetInternetConnectionProfile()
            .map_err(|_|"No internet profile. Check your connection.")?;
        let manager=Manager::CreateFromConnectionProfile(&profile)?;
        Ok(Self{manager,direct:None,rules:HashMap::new()})
    }
    pub fn read(&mut self)->Result<Snapshot>{
        let m=&self.manager;
        let status=m.TetheringOperationalState()?;
        if self.direct.as_ref().is_some_and(|d|!d.active()) {let router=self.direct.take().is_some_and(|d|d.server.is_some());if router{return Err("Router stopped. Check source and DHCP.".into())}}
        let direct=self.direct.is_some();
        let on=direct||status==State::On;
        if !on {self.rules.clear();}
        let c=m.GetCurrentAccessPointConfiguration()?;
        let mut devices=vec![];
        if let Some(ap)=&self.direct {
            devices=ap.devices();
            for d in &mut devices {
                if let Some((ip,rate,_))=self.rules.get(&d.mac) && ip.to_string()==d.ip {d.rate=*rate;}
            }
        } else if on {
            for client in m.GetTetheringClients()? {
                let mac=client.MacAddress()?.to_string();
                let mut addr=None;
                for host in client.HostNames()? {
                    if let Ok(ip)=host.RawName()?.to_string().parse::<Ipv4Addr>() {
                        if ip.is_private() {addr=Some(ip);break;}
                    }
                }
                if addr.is_none(){addr=crate::rules::neighbor(&mac);}
                let rate=self.rules.get(&mac).filter(|r|Some(r.0)==addr).map_or(0,|r|r.1);
                devices.push(Device{mac,ip:addr.map(|x|x.to_string()).unwrap_or_default(),rate});
            }
        }
        devices.sort_by(|a,b|a.mac.cmp(&b.mac));
        self.rules.retain(|mac,(ip,_,_)|devices.iter().any(|d|&d.mac==mac && d.ip==ip.to_string()));
        let (source,details)=self.direct.as_ref().map(|d|(d.source.clone(),if let Some(server)=&d.server{if server.running(){"GW 192.168.213.1".to_owned()}else{"DHCP stopped. Restart hotspot.".to_owned()}}else{crate::adapter::status(d.index)})).unwrap_or_default();
        Ok(Snapshot{source,details,direct,on,ready:on||status==State::Off,name:c.Ssid()?.to_string(),
            pass:c.Passphrase()?.to_string(),band:c.Band().unwrap_or(Band::Auto).0,devices})
    }
    pub fn apply(&mut self,cmd:Command)->Result<()> {
        let m=&self.manager;
        if matches!(cmd,Command::Start(_,None)|Command::Power(true)) && crate::adapter::restricted(){
            return Err("Windows ICS restricted by policy.".into())
        }
        match cmd {
            Command::Quit=>return Ok(()),
            Command::Start(choice,pool)=>{
                if self.direct.is_some()||m.TetheringOperationalState()?!=State::Off{return Err("Turn off sharing first.".into())}
                if unsafe{windows_sys::Win32::UI::Shell::IsUserAnAdmin()==0}{return Err("Open Internet & DHCP for admin access.".into())}
                let explicit=!choice.is_empty()&&choice!="Automatic";
                let source=if explicit{
                    crate::adapter::sources().into_iter().find(|s|s.name==choice).ok_or("Selected adapter disconnected.")?.id
                }else{
                    NetworkInformation::GetInternetConnectionProfile()?.NetworkAdapter()?.NetworkAdapterId()?
                };
                let c=m.GetCurrentAccessPointConfiguration()?;
                let ap=if pool.is_some(){
                    crate::direct::Direct::publish(source,&c.Ssid()?,&c.Passphrase()?,explicit,pool)?
                }else{crate::direct::Direct::start(source,c.Ssid()?,c.Passphrase()?,explicit)?};
                if !ap.active(){return Err("Windows did not enable sharing.".into())}
                self.direct=Some(ap);
            }
            Command::Power(on)=>{
                if self.direct.is_some(){
                    if !on {self.rules.clear();self.direct=None;}
                    return Ok(())
                }
                let state=m.TetheringOperationalState()?;
                if (on && state==State::On)||(!on && state==State::Off){return Ok(())}
                if !matches!(state,State::On|State::Off){return Err("Windows is switching modes. Retry shortly.".into())}
                if on && std::env::args().any(|a|a=="--direct") {
                    let c=m.GetCurrentAccessPointConfiguration()?;
                    let src=NetworkInformation::GetInternetConnectionProfile()?.NetworkAdapter()?.NetworkAdapterId()?;
                    self.direct=Some(crate::direct::Direct::start(src,c.Ssid()?,c.Passphrase()?,false)?);
                    return Ok(())
                }
                let op=if on {m.StartTetheringAsync()?} else {m.StopTetheringAsync()?};
                let result=op.join()?;
                let status=result.Status()?;
                if status==Status::Unknown && on && unsafe{windows_sys::Win32::UI::Shell::IsUserAnAdmin()!=0}
                    && m.TetheringOperationalState()?==State::Off {
                    let c=m.GetCurrentAccessPointConfiguration()?;
                    let src=NetworkInformation::GetInternetConnectionProfile()?.NetworkAdapter()?.NetworkAdapterId()?;
                    self.direct=Some(crate::direct::Direct::start(src,c.Ssid()?,c.Passphrase()?,false)?);
                    return Ok(())
                }
                if status!=Status::Success {
                    return Err(match status.0 {
                        1=>"Start/stop failed. Try Admin in Advanced.".into(),
                        3=>"Turn Wi-Fi on in Windows first.".into(),
                        6=>"Windows is busy. Retry shortly.".into(),
                        8=>"Internet access is limited.".into(),
                        11=>"Band conflict. Try Auto.".into(),
                        n=>format!("Hotspot error {n}. Check Windows sharing.").into()
                    })
                }
                if !on {self.rules.clear();}
            }
            Command::Save(name,pass,band)=>{
                if self.direct.is_some()||m.TetheringOperationalState()?!=State::Off {return Err("Turn off sharing before editing.".into())}
                if name.trim().is_empty()||name.len()>32 || !(8..=63).contains(&pass.len()) ||
                    !pass.bytes().all(|b|(32..127).contains(&b)) || !(0..=2).contains(&band) {
                    return Err("Invalid hotspot settings.".into());
                }
                let c=m.GetCurrentAccessPointConfiguration()?;
                if band!=0 && !c.IsBandSupported(Band(band))? {return Err("Unsupported band. Try Auto.".into())}
                c.SetSsid(&HSTRING::from(name))?;
                c.SetPassphrase(&HSTRING::from(pass))?;
                c.SetBand(Band(band))?;
                m.ConfigureAccessPointAsync(&c)?.join()?;
            }
            Command::Policy(mac,ip,rate)=>{
                if let Some(server)=self.direct.as_ref().and_then(|ap|ap.server.as_ref()){return server.policy(mac,ip,rate)}
                if rate==0 {self.rules.remove(&mac);return Ok(())}
                let addr=ip.parse::<Ipv4Addr>()?;
                let current=self.read()?;
                if !current.devices.iter().any(|d|d.mac==mac && d.ip==ip)
                    || !addr.is_private() || crate::rules::neighbor(&mac)!=Some(addr) {
                    return Err("Waiting for a verified IPv4 lease.".into());
                }
                let rule=Rule::install(addr,rate)?;
                self.rules.insert(mac,(addr,rate,rule));
            }
        }
        Ok(())
    }
}
pub fn probe(cycle:bool)->Result<()> {
    init()?;
    let mut engine=Engine::connect()?;
    let before=engine.read()?;
    let mut report=format!("ready={} sharing={} clients={} band={}\n",before.ready,before.on,before.devices.len(),before.band);
    report.push_str(&format!("domain_policy={} sources={:?}\n",crate::adapter::restricted(),crate::adapter::sources().iter().map(|a|a.name.as_str()).collect::<Vec<_>>()));
    report.push_str(&format!("npcap_installed={} dhcp_listeners={:?}\n",crate::port::installed(),crate::adapter::listeners(67)?));
    if cycle {
        if !before.ready || before.on {return Err("Already active or busy; skipped".into())}
        engine.apply(Command::Power(true))?;
        std::thread::sleep(Duration::from_secs(4));
        let active=engine.read();
        let stop=engine.apply(Command::Power(false));
        stop?;
        report.push_str(&format!("started={} stopped={}\n",active?.on,!engine.read()?.on));
    }
    std::fs::write("network-check.log",report)?;
    Ok(())
}

pub fn bind(ui:&crate::Dashboard)->(std::sync::mpsc::Sender<Command>,std::thread::JoinHandle<()>) {
    use slint::{ComponentHandle,ModelRc};
    use std::sync::mpsc::{channel,RecvTimeoutError};
    ui.set_admin(unsafe {windows_sys::Win32::UI::Shell::IsUserAnAdmin()!=0});
    let w=ui.as_weak();
    ui.on_elevate(move ||{
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null,null_mut};
        if let Ok(path)=std::env::current_exe() {
            let file:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
            let u=w.unwrap();
            let mut args=String::new();
            if u.get_choice()!="Automatic" {
                let Some(source)=crate::adapter::sources().into_iter().find(|a|a.name==u.get_choice().as_str()) else {u.set_note("Selected adapter disconnected.".into());return};
                args.push_str(&format!(" --source-id={:?}",source.id));
            }
            if u.get_custom(){
                let Ok(pool)=crate::dhcp::Pool::parse(&u.get_first(),&u.get_last(),&u.get_hours(),&u.get_dns())else{u.set_note("Check pool and DNS values.".into());return};
                args.push_str(&format!(" --pool={},{},{},{}",pool.start,pool.end,pool.hours,pool.dns));
            }
            let params:Vec<u16>=args.trim().encode_utf16().chain(Some(0)).collect();
            let result=unsafe { windows_sys::Win32::UI::Shell::ShellExecuteW(null_mut(),
                windows_sys::w!("runas"),file.as_ptr(),params.as_ptr(),null(),1) };
            if result as usize>32 {let _=slint::quit_event_loop();}
            else {w.unwrap().set_note("Administrator launch cancelled.".into());}
        }
    });
    for arg in std::env::args().skip(1){
        if let Some(id)=arg.strip_prefix("--source-id="){
            let name=crate::adapter::sources().into_iter().find(|s|format!("{:?}",s.id)==id).map(|s|s.name).unwrap_or_else(||"Disconnected".to_string());
            ui.set_choice(name.into());
        }
        if let Some(raw)=arg.strip_prefix("--pool="){
            let parts=raw.split(',').collect::<Vec<_>>();
            if let [a,b,h,d]=parts.as_slice() && crate::dhcp::Pool::parse(a,b,h,d).is_ok(){
                ui.set_custom(true);ui.set_first((*a).into());ui.set_last((*b).into());ui.set_hours((*h).into());ui.set_dns((*d).into());
            }
        }
    }
    let (send,rx)=channel::<Command>();
    let handler=||{
        let weak=ui.as_weak();
        let tx=send.clone();
        move |cmd| {
            let ui=weak.unwrap();
            if ui.get_busy(){return}
            if matches!(cmd,Command::Policy(..)) && !ui.get_admin() {
                ui.set_note("Use Run as administrator for rules.".into());return
            }
            if tx.send(cmd).is_ok(){ui.set_busy(true);ui.set_note("Applying…".into());}
            else {ui.set_note("Network worker unavailable.".into());}
        }
    };
    let power=handler();
    let window=ui.as_weak();
    ui.on_power(move |on|{
        if !on {power(Command::Power(false));return}
        let u=window.unwrap();
        let pool=if u.get_custom(){
            match crate::dhcp::Pool::parse(&u.get_first(),&u.get_last(),&u.get_hours(),&u.get_dns()){
                Ok(v)=>Some(v),Err(e)=>{u.set_note(e.to_string().into());return}
            }
        }else{None};
        power(Command::Start(u.get_choice().to_string(),pool))
    });
    let save=handler();ui.on_save(move|name,pass,band|save(Command::Save(name.to_string(),pass.to_string(),band)));
    let policy=handler();ui.on_policy(move|mac,ip,rate|policy(Command::Policy(mac.to_string(),ip.to_string(),rate)));
    let weak=ui.as_weak();
    let startup=std::env::args().any(|a|a=="--share-test").then(||{
        let pool=if ui.get_custom(){Some(crate::dhcp::Pool::parse(&ui.get_first(),&ui.get_last(),&ui.get_hours(),&ui.get_dns()).ok()?)}else{None};
        Some(Command::Start(ui.get_choice().to_string(),pool))
    }).flatten();
    if startup.is_some(){ui.set_busy(true);ui.set_note("Starting hotspot…".into());}
    let thread=std::thread::spawn(move||{
        let initialized=init().is_ok();
        let mut engine=None;
        let mut command=startup;
        let mut sources=vec![];
        let mut previous=vec![];
        let mut last_error=false;
        loop {
            let action=command.is_some();
            let npcap=crate::port::installed();
            let restricted=initialized && crate::adapter::restricted();
            let mut update=None;
            if engine.is_none()||action {
                let adapters=crate::adapter::sources();
                if adapters!=sources || sources.is_empty(){
                    sources=adapters;
                    update=Some(sources.iter().map(|a|a.name.clone()).collect::<Vec<_>>());
                }
            }
            let save=matches!(command,Some(Command::Save(..)));
            let result=(||->Result<_>{
                if !initialized{return Err("Windows Runtime unavailable.".into())}
                if engine.is_none(){engine=Some(Engine::connect()?);}
                let e=engine.as_mut().unwrap();
                let error=command.take().and_then(|c|e.apply(c).err().map(|x|x.to_string()));
                Ok((e.read()?,error))
            })();
            let (state,problem)=match result {
                Ok((s,msg))=>(Some(s),msg),
                Err(e)=>{engine=None;(None,Some(e.to_string()))}
            };
            let active=state.as_ref().is_some_and(|s|s.on);
            let devices=state.as_ref().map(|s|s.devices.clone()).unwrap_or_default();
            let changed=previous!=devices;
            previous=devices;
            let reset=last_error;
            last_error=state.is_none();
            if !active && !action {engine=None;}
            if std::env::args().any(|a|a=="--share-test") && action {
                if let Ok(path)=std::env::current_exe() {
                    use std::io::Write;
                    if let Ok(mut f)=std::fs::OpenOptions::new().write(true).create_new(true).open(path.with_extension("log")){
                        let _=writeln!(f,"active={active} error={problem:?}");
                        if let Some(snapshot)=&state{let _=writeln!(f,"source={} {}",snapshot.source,snapshot.details);}
                        for a in &sources {let _=writeln!(f,"adapter {} {}",a.index,a.name);}
                    }
                }
            }
            if weak.upgrade_in_event_loop(move |ui|{
                ui.set_restricted(restricted);
                ui.set_npcap(npcap);
                if let Some(names)=update {
                    let mut list=vec![slint::SharedString::from("Automatic")];
                    list.extend(names.into_iter().map(slint::SharedString::from));
                    ui.set_sources(ModelRc::from(list.as_slice()));
                }
                if action {ui.set_busy(false);}
                let ok=problem.is_none();
                if let Some(error)=problem {
                    ui.set_note(error.into());
                    if !active && !ui.window().is_visible(){let _=ui.show();}
                }
                else if action||reset||active!=ui.get_sharing()||ui.get_note().starts_with("Reading") {
                    ui.set_note(if active {"Sharing enabled"} else {"Ready"}.into());
                }
                if changed {
                    let list:Vec<crate::Client>=state.as_ref().into_iter().flat_map(|s|s.devices.iter())
                        .map(|d|crate::Client{ip:d.ip.as_str().into(),mac:d.mac.as_str().into(),rate:d.rate}).collect();
                    if !list.iter().any(|d|d.mac==ui.get_selected()) { ui.set_selected("".into()); }
                    ui.set_clients(ModelRc::from(list.as_slice()));
                }
                if state.is_none(){ui.set_sharing(false);ui.set_password("".into());ui.set_ssid("Unavailable".into());}
                ui.set_ready(state.as_ref().is_some_and(|s|s.ready));
                if let Some(s)=state {
                    ui.set_direct(s.direct);
                    ui.set_live_source(s.source.into());
                    ui.set_info(s.details.into());
                    ui.set_sharing(s.on);
                    ui.set_ssid(s.name.into());
                    ui.set_password(s.pass.into());
                    ui.set_band(if (0..=2).contains(&s.band){s.band}else{0});
                    if save && ok && ui.get_page()==2 {ui.invoke_open(0);}
                }
            }).is_err(){break}
            command=match rx.recv_timeout(Duration::from_secs(if active {2}else{5})){
                Ok(Command::Quit)=>break,Ok(c)=>Some(c),Err(RecvTimeoutError::Timeout)=>None,Err(_)=>break
            };
        }
    });
    (send,thread)
}
