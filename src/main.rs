use native_tls::{Identity, TlsAcceptor, TlsStream};
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        mpsc::{self, Sender},
        Arc, Mutex,
    },
    thread,
};

type Clients = Arc<Mutex<HashMap<String, Sender<String>>>>;

#[derive(Debug, PartialEq)]
enum Command<'a> {
    Join(&'a str),
    Public(&'a str),
    Private { recipient: &'a str, message: &'a str },
    Exit,
}

enum JoinResponse {
    Ok(String),
    EmptyUsername,
    AlreadyJoined,
    UsernameTaken,
    InvalidCharacter,
    NameTooLong,
}

impl JoinResponse {
    fn to_protocol_code(&self) -> &'static str {
        match self {
            JoinResponse::Ok(_) => "100",
            JoinResponse::UsernameTaken => "101",
            JoinResponse::NameTooLong => "102",
            JoinResponse::InvalidCharacter => "103",
            JoinResponse::EmptyUsername => "104",
            JoinResponse::AlreadyJoined => "500",
        }
    }
}

fn is_valid_username(name: &str) -> bool {
    !name.is_empty() && name.len() <= 16 && name.chars().all(|c| c.is_ascii_alphanumeric())
}

fn contains_crlf(text: &str) -> bool {
    text.contains('\r') || text.contains('\n')
}

fn parse_command(line: &str) -> Result<Command<'_>, ()> {
    if let Some(username) = line.strip_prefix("JOIN ") {
        return Ok(Command::Join(username));
    }
    if line == "JOIN" {
        return Ok(Command::Join(""));
    }

    if let Some(message) = line.strip_prefix("PUBLIC ") {
        return Ok(Command::Public(message));
    }
    if line == "PUBLIC" {
        return Ok(Command::Public(""));
    }

    if let Some(rest) = line.strip_prefix("PRIVATE ") {
        let (recipient, message) = match rest.split_once(' ') {
            Some((r, m)) => (r, m),
            None => (rest, ""),
        };
        return Ok(Command::Private { recipient, message });
    }
    if line == "PRIVATE" {
        return Ok(Command::Private {
            recipient: "",
            message: "",
        });
    }

    if line == "EXIT" {
        return Ok(Command::Exit);
    }

    Err(())
}

fn validate_and_join(
    username: &str,
    current_user: &mut Option<String>,
    clients: &Clients,
    tx: &Sender<String>,
) -> JoinResponse {
    if current_user.is_some() {
        return JoinResponse::AlreadyJoined;
    }

    let trimmed = username.trim();
    if trimmed.is_empty() {
        return JoinResponse::EmptyUsername;
    }

    if trimmed.len() > 16 {
        return JoinResponse::NameTooLong;
    }

    if !trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        return JoinResponse::InvalidCharacter;
    }

    let mut map = clients.lock().unwrap();
    if map.contains_key(trimmed) {
        return JoinResponse::UsernameTaken;
    }

    map.insert(trimmed.to_string(), tx.clone());
    *current_user = Some(trimmed.to_string());

    JoinResponse::Ok(trimmed.to_string())
}

fn broadcast(clients: &Clients, message: &str) {
    let map = clients.lock().unwrap();
    let formatted = format!("{}\r\n", message);
    for tx in map.values() {
        let _ = tx.send(formatted.clone());
    }
}

fn send_code(tx: &Sender<String>, code: &str) {
    let _ = tx.send(format!("{}\r\n", code));
}

fn main() {
    let mut file = File::open("identity.pfx").expect("Failed to open identity.pfx");
    let mut identity_bytes = vec![];
    file.read_to_end(&mut identity_bytes)
        .expect("Failed to read identity.pfx");

    let identity =
        Identity::from_pkcs12(&identity_bytes, "password123").expect("Failed to parse PKCS#12");
    let acceptor = Arc::new(TlsAcceptor::new(identity).expect("Failed to build TlsAcceptor"));

    let listener = TcpListener::bind("0.0.0.0:3500").unwrap();
    let clients: Clients = Arc::new(Mutex::new(HashMap::new()));
    println!("TLS Server listening on 127.0.0.1:3500...");

    for stream in listener.incoming() {
        let Ok(tcp_stream) = stream else { continue };
        let clients_clone = Arc::clone(&clients);
        let acceptor_clone = Arc::clone(&acceptor);

        thread::spawn(move || match acceptor_clone.accept(tcp_stream) {
            Ok(tls_stream) => {
                println!("Client connected over TLS!");
                handle_connection(tls_stream, clients_clone);
            }
            Err(e) => {
                eprintln!("TLS handshake failed: {}", e);
            }
        });
    }
}

fn handle_connection(tls_stream: TlsStream<TcpStream>, clients: Clients) {
    let (tx, rx) = mpsc::channel::<String>();
    let shared_stream = Arc::new(Mutex::new(tls_stream));

    let writer_stream = Arc::clone(&shared_stream);
    thread::spawn(move || {
        while let Ok(msg) = rx.recv() {
            let mut stream = writer_stream.lock().unwrap();
            if stream.write_all(msg.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
        }
    });

    {
        let stream = shared_stream.lock().unwrap();
        let _ = stream
            .get_ref()
            .set_read_timeout(Some(std::time::Duration::from_millis(50)));
    }

    let mut current_user: Option<String> = None;
    let mut raw_bytes = Vec::new();
    let mut read_buf = [0u8; 1024];

    loop {
        let read_result = {
            let mut stream = shared_stream.lock().unwrap();
            stream.read(&mut read_buf)
        };

        match read_result {
            Ok(0) => break,
            Ok(n) => raw_bytes.extend_from_slice(&read_buf[..n]),
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            Err(_) => break,
        }

        while let Some(newline_pos) = raw_bytes.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = raw_bytes.drain(..=newline_pos).collect();

            let Ok(raw_line) = std::str::from_utf8(&line_bytes) else {
                println!("ERROR -> Invalid UTF-8 bytes");
                send_code(&tx, "500");
                continue;
            };

            let Some(line) = raw_line.strip_suffix("\r\n") else {
                println!("ERROR -> Missing \\r\\n on line {:?}", raw_line);
                send_code(&tx, "500");
                continue;
            };

            if contains_crlf(line) {
                println!("ERROR -> Embedded CR or LF in line {:?}", line);
                send_code(&tx, "500");
                continue;
            }

            match parse_command(line) {
                Ok(Command::Join(username)) => {
                    let response = validate_and_join(username, &mut current_user, &clients, &tx);
                    let code = response.to_protocol_code();
                    println!("JOIN -> {}", code);
                    send_code(&tx, code);

                    if let JoinResponse::Ok(ref user) = response {
                        broadcast(&clients, &format!("JOINED {}", user));
                    }
                }
                Ok(Command::Public(message)) => {
                    let Some(ref sender) = current_user else {
                        send_code(&tx, "500");
                        continue;
                    };

                    if message.is_empty() {
                        send_code(&tx, "500");
                        continue;
                    }

                    if message.chars().count() > 1000 {
                        send_code(&tx, "301");
                        continue;
                    }

                    println!("PUBLIC [{}] -> {}", sender, message);
                    broadcast(&clients, &format!("PUBLIC {}: {}", sender, message));
                    send_code(&tx, "300");
                }
                Ok(Command::Private { recipient, message }) => {
                    let Some(ref sender) = current_user else {
                        send_code(&tx, "500");
                        continue;
                    };

                    if !is_valid_username(recipient) {
                        send_code(&tx, "403");
                        continue;
                    }

                    if message.is_empty() {
                        send_code(&tx, "500");
                        continue;
                    }

                    if message.chars().count() > 1000 {
                        send_code(&tx, "402");
                        continue;
                    }

                    let map = clients.lock().unwrap();
                    if let Some(target_tx) = map.get(recipient) {
                        let _ = target_tx.send(format!("PRIVATE {}: {}\r\n", sender, message));
                        send_code(&tx, "400");
                    } else {
                        send_code(&tx, "401");
                    }
                }
                Ok(Command::Exit) => {
                    println!("EXIT -> closing connection");
                    send_code(&tx, "200");
                    thread::sleep(std::time::Duration::from_millis(20));
                    return cleanup_user(current_user, &clients);
                }
                Err(_) => {
                    println!("ERROR -> Malformed command on line {:?}", line);
                    send_code(&tx, "500");
                }
            }
        }
    }

    cleanup_user(current_user, &clients);
}

fn cleanup_user(current_user: Option<String>, clients: &Clients) {
    if let Some(user) = current_user {
        clients.lock().unwrap().remove(&user);
        broadcast(clients, &format!("LEFT {}", user));
        println!("User '{}' removed from active members.", user);
    }
    println!("Client disconnected.");
}
