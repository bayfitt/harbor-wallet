#![forbid(unsafe_code)]
use std::path::Path;
use transport::{hosting::Service, mesh};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [cmd,root,tcp,udp,i2p] if cmd=="prepare-routes"&&matches!(i2p.as_str(),"on"|"off")=>{
            let parse=|s:&str|if s=="off"{Ok(None)}else{s.parse::<std::net::Ipv4Addr>().map(Some)};
            transport::broker::prepare_routes(Path::new(root),parse(tcp)?,parse(udp)?,i2p=="on")?;
            println!("Saved private route settings. Restart the tenant service to apply.");
        }
        [cmd, role] if cmd == "check" || cmd == "probe" => {
            let svc = Service::parse(role)?;
            svc.check()?;
            if cmd == "probe" {
                svc.probe()?
            }
            println!(
                "{} · tenant to {} · onion port {} to {}",
                svc.label(),
                svc.destination(),svc.onion_target().0,svc.onion_target().1
            );
        }
        [cmd, folder] if cmd=="proof-files"=> transport::hosting::serve_proofs(Path::new(folder))?,
        [cmd,role,root] if cmd=="mesh-init"=>{
            let svc=Service::parse(role)?;
            if !matches!(svc,Service::Recovery | Service::Clawback){return Err("Tower role required".into())}
            let folder=Path::new(root).join(harbor_net::NAME).join(svc.label());
            std::fs::create_dir_all(&folder)?;
            mesh::create_key(&folder)?;
        }
        [cmd,role,root,ip] if matches!(cmd.as_str(),"mesh-card"|"mesh-serve"|"mesh-probe")=>{
            let svc=Service::parse(role)?;
            let folder=Path::new(root).join(harbor_net::NAME).join(svc.label());
            let ip=ip.parse()?;
            match cmd.as_str(){
                "mesh-card"=>println!("{}",mesh::read_card(svc,&folder,ip)?),
                "mesh-serve"=>mesh::run_gateway(svc,&folder,ip)?,
                _=>mesh::probe_gateway(svc,&folder,ip)?,
            }
        }
        [cmd,role,root] if cmd=="serve-private"=> Service::parse(role)?.serve_private(Path::new(root))?,
        [cmd,role,root] if cmd=="tor-probe"=> Service::parse(role)?.tor_probe(Path::new(root))?,
        [cmd, role, root] if cmd == "serve" => {
            let svc = Service::parse(role)?;
            svc.serve(Path::new(root), |name| {
                println!("{} service identity tcp://{name}:{}", svc.label(),svc.onion_target().0);Ok(())
            })?
        }
        _ => return Err(
            "Usage: harbor-onion check|probe ROLE, proof-files DIRECTORY, serve|serve-private|tor-probe|mesh-init ROLE PRIVATE_DIRECTORY, or mesh-card|mesh-serve|mesh-probe ROLE PRIVATE_DIRECTORY TAILNET_IP"
                .into(),
        ),
    }
    Ok(())
}
