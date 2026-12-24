// SPDX-License-Identifier: Apache-2.0
//! The app's side of TASK-877 for `deploy/check_provision.py`: the exported
//! calls against a real `sshd`, one line of stdout per event. Everything comes
//! from the environment, the secrets are the script's throwaway ones.
//!
//! `LOG` is a file that gets what every crate logs, at the most talkative
//! level: the script looks for the secrets in it.
#![allow(clippy::print_stdout)]

use std::sync::{Arc, Mutex};

use min_ffi::node_link::parse_node_link_roads;
use min_ffi::{
    node_server_key, probe_node, NodeInstallListener, NodeInstallOutcome, NodeInstallRequest,
    NodeInstallStep, NodeInstaller, NodeServerLogin, TcpPeer,
};
use min_provision::Release;
use min_transport::tls::OpensslConnector;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Steps {
    installer: Arc<NodeInstaller>,
    cancel_at: Option<String>,
}

impl NodeInstallListener for Steps {
    fn on_step(&self, step: NodeInstallStep) {
        println!("step {step:?}");
        if self.cancel_at == Some(format!("{step:?}")) {
            self.installer.cancel();
        }
    }
}

/// Whether the node of the link answers, as the app checks it.
async fn answers(link: &str) -> bool {
    let Some(road) = parse_node_link_roads(link).and_then(|r| r.into_iter().next()) else {
        return false;
    };
    probe_node(TcpPeer {
        addr: format!("{}:{}", road.host, road.port),
        expect_id_hex: None,
        wrapper: road.wrapper,
        pin: road.pin,
        sni: road.sni,
        alternates: Vec::new(),
        try_order: Vec::new(),
    })
    .await
}

#[tokio::main]
async fn main() {
    if let Some(path) = var("LOG") {
        let file = std::fs::File::options()
            .create(true)
            .append(true)
            .open(path);
        let file = Mutex::new(file.expect("LOG"));
        tracing_subscriber::fmt()
            .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
            .with_ansi(false)
            .with_writer(file)
            .init();
    }
    min_transport::install_tls_connector(Arc::new(OpensslConnector::new().expect("openssl")));
    let host = var("HOST").expect("HOST");
    let port = var("PORT").and_then(|p| p.parse().ok()).expect("PORT");
    let allow_classical = var("CLASSICAL").is_some();
    let Some(user) = var("LOGIN") else {
        match node_server_key(host, port, allow_classical).await {
            Ok(k) => println!(
                "key {} {} {} {}",
                k.fingerprint, k.algorithm, k.key_exchange, k.post_quantum
            ),
            Err(e) => println!("error {e:?}"),
        }
        return;
    };
    let request = NodeInstallRequest {
        host,
        port,
        allow_classical,
        fingerprint: var("FINGERPRINT").unwrap_or_default(),
        user,
        login: match var("KEY_FILE") {
            Some(path) => NodeServerLogin::Key {
                private_key: std::fs::read_to_string(path).expect("KEY_FILE"),
                passphrase: var("PASSPHRASE"),
            },
            None => NodeServerLogin::Password {
                password: var("PASSWORD").unwrap_or_default(),
            },
        },
        sudo_password: var("SUDO_PASSWORD"),
        keep_messages: var("RELAY").is_none(),
        russian: var("RUSSIAN").is_some(),
        node_port: var("NODE_PORT").and_then(|p| p.parse().ok()),
    };
    let release = var("RELEASE_URL").map(|url| Release {
        url,
        key: var("RELEASE_KEY").unwrap_or_default(),
    });
    let installer = NodeInstaller::new();
    let steps = Steps {
        installer: installer.clone(),
        cancel_at: var("CANCEL_AT"),
    };
    match installer.install(request, release, Arc::new(steps)).await {
        Ok(outcome) => {
            let node = match outcome {
                NodeInstallOutcome::Ready { node } => node,
                NodeInstallOutcome::OtherAddress { hosts, node } => {
                    println!("other {}", hosts.join(" "));
                    node
                }
            };
            for a in &node.advice {
                println!("advice {:?} {:?} {:?}", a.topic, a.good, a.package_manager);
            }
            println!("already {} {:?}", node.already, node.keeps_messages);
            println!("answers {}", answers(&node.link).await);
            println!("link {}", node.link);
        }
        Err(e) => println!("error {e:?}"),
    }
}
