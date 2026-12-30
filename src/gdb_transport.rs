//! RSP uses a TCP socket by default. When Windows localhost forwarding is down,
//! an explicit Ubuntu connection can use the distribution's existing nc over stdio.
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub enum Reader {
    Tcp(TcpStream),
    #[cfg(windows)]
    Ubuntu(ubuntu::Pipe),
}

pub enum Writer {
    Tcp(TcpStream),
    #[cfg(windows)]
    Ubuntu(
        std::process::ChildStdin,
        std::sync::Arc<std::sync::Mutex<std::process::Child>>,
    ),
}

pub struct Link {
    pub input: Reader,
    pub output: Writer,
    pub name: String,
}

impl Link {
    pub fn tcp(stream: TcpStream, timeout: Duration) -> io::Result<Self> {
        let name = stream.peer_addr()?.to_string();
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(Self {
            input: Reader::Tcp(stream.try_clone()?),
            output: Writer::Tcp(stream),
            name,
        })
    }

    #[cfg(not(windows))]
    pub fn ubuntu(_port: u16) -> io::Result<Self> {
        Err(io::Error::other("WSL 内直连仅适用于 Windows"))
    }

    #[cfg(windows)]
    pub fn ubuntu(port: u16) -> io::Result<Self> {
        ubuntu::connect(port)
    }
}

impl Reader {
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_read_timeout(timeout),
            #[cfg(windows)]
            Self::Ubuntu(p) => {
                p.timeout = timeout;
                Ok(())
            }
        }
    }

    pub fn check_open(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => {
                s.set_nonblocking(true)?;
                let result = s.peek(&mut [0u8; 1]);
                s.set_nonblocking(false)?;
                match result {
                    Ok(0) => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "gdbserver 已断开",
                    )),
                    Err(e) if e.kind() != io::ErrorKind::WouldBlock => Err(e),
                    _ => Ok(()),
                }
            }
            #[cfg(windows)]
            Self::Ubuntu(p) => p.check_open(),
        }
    }
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            #[cfg(windows)]
            Self::Ubuntu(p) => p.read(buf),
        }
    }
}

impl Writer {
    pub fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        let out: &mut dyn Write = match self {
            Self::Tcp(s) => s,
            #[cfg(windows)]
            Self::Ubuntu(s, _) => s,
        };
        out.write_all(bytes)?;
        out.flush()
    }

    pub fn shutdown(&self) {
        match self {
            Self::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            #[cfg(windows)]
            Self::Ubuntu(_, child) => {
                let _ = child.lock().expect("WSL process").kill();
            }
        }
    }
}

#[cfg(windows)]
mod ubuntu {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::{mpsc, Arc, Mutex};

    pub struct Pipe {
        child: Arc<Mutex<Child>>,
        rx: mpsc::Receiver<io::Result<Vec<u8>>>,
        buf: io::Cursor<Vec<u8>>,
        pub timeout: Option<Duration>,
    }

    fn closed() -> io::Error {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Ubuntu 直连已关闭。请检查 Ubuntu、/usr/bin/nc 和正在监听的 gdbserver",
        )
    }

    impl Pipe {
        pub fn check_open(&self) -> io::Result<()> {
            if self
                .child
                .lock()
                .expect("WSL process")
                .try_wait()?
                .is_some()
            {
                return Err(closed());
            }
            Ok(())
        }
    }

    impl Read for Pipe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.buf.position() as usize == self.buf.get_ref().len() {
                let data = match self.timeout {
                    Some(d) => self.rx.recv_timeout(d).map_err(|e| match e {
                        mpsc::RecvTimeoutError::Timeout => {
                            io::Error::new(io::ErrorKind::TimedOut, "Ubuntu 直连超时")
                        }
                        _ => closed(),
                    })?,
                    None => self.rx.recv().map_err(|_| closed())?,
                }?;
                self.buf = io::Cursor::new(data);
            }
            self.buf.read(buf)
        }
    }

    impl Drop for Pipe {
        fn drop(&mut self) {
            let mut child = self.child.lock().expect("WSL process");
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn connect(port: u16) -> io::Result<Link> {
        let root = std::env::var_os("SystemRoot")
            .ok_or_else(|| io::Error::other("缺少 Windows 系统目录"))?;
        // No shell, command line, target path or arbitrary hostname from the page.
        let mut child = Command::new(std::path::PathBuf::from(root).join("System32/wsl.exe"))
            .args([
                "-d",
                "Ubuntu",
                "--exec",
                "/usr/bin/nc",
                "-n",
                "-N",
                "127.0.0.1",
            ])
            .arg(port.to_string())
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = child.stdout.take().expect("piped stdout");
        let (tx, rx) = mpsc::sync_channel(8);
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match stdout.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Ok(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });
        let child = Arc::new(Mutex::new(child));
        let pipe = Pipe {
            child: child.clone(),
            rx,
            buf: io::Cursor::new(Vec::new()),
            timeout: Some(Duration::from_secs(6)),
        };
        Ok(Link {
            input: Reader::Ubuntu(pipe),
            output: Writer::Ubuntu(stdin, child),
            name: format!("Ubuntu 127.0.0.1:{port}"),
        })
    }
}
