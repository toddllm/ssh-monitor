use std::process::Command;
use std::ffi::CString;
use rusqlite::{params, Connection, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct SshConnection {
    timestamp: String,
    username: String,
    source_ip: String,
    source_port: u32,
    session_id: Option<String>,
    terminal: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CommandExecution {
    timestamp: String,
    session_id: Option<String>,
    username: String,
    command: String,
    working_directory: String,
    pid: u32,
}

#[derive(Debug)]
struct SshTracker {
    db: Connection,
}

impl SshTracker {
    fn uid_to_username(&self, uid: u32) -> Option<String> {
        // Use getent passwd to get username from UID
        let output = Command::new("getent")
            .args(&["passwd", &uid.to_string()])
            .output()
            .ok()?;
            
        if output.status.success() {
            let content = String::from_utf8_lossy(&output.stdout);
            if let Some(first_line) = content.lines().next() {
                // Parse "username:x:uid:gid:..." format
                if let Some(username) = first_line.split(':').next() {
                    return Some(username.to_string());
                }
            }
        }
        None
    }

    fn new(db_path: &str) -> Result<Self> {
        let db = Connection::open(db_path)?;
        
        // Create tables
        db.execute(
            "CREATE TABLE IF NOT EXISTS ssh_connections (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                source_port INTEGER,
                session_id TEXT,
                terminal TEXT
            )",
            [],
        )?;

        db.execute(
            "CREATE TABLE IF NOT EXISTS commands (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                session_id TEXT,
                username TEXT NOT NULL,
                command TEXT NOT NULL,
                working_directory TEXT,
                pid INTEGER
            )",
            [],
        )?;

        db.execute(
            "CREATE TABLE IF NOT EXISTS last_processed (
                id INTEGER PRIMARY KEY,
                log_type TEXT UNIQUE,
                last_timestamp TEXT NOT NULL
            )",
            [],
        )?;

        Ok(SshTracker { db })
    }

    fn get_last_processed_timestamp(&self, log_type: &str) -> Result<Option<String>> {
        let mut stmt = self.db.prepare(
            "SELECT last_timestamp FROM last_processed WHERE log_type = ?1"
        )?;
        
        let result = stmt.query_row([log_type], |row| {
            Ok(row.get::<_, String>(0)?)
        });

        match result {
            Ok(timestamp) => Ok(Some(timestamp)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn update_last_processed_timestamp(&self, log_type: &str, timestamp: &str) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO last_processed (log_type, last_timestamp) VALUES (?1, ?2)",
            params![log_type, timestamp],
        )?;
        Ok(())
    }

    fn parse_auth_log(&mut self) -> Result<()> {
        println!("Parsing SSH connections from auth.log...");
        
        let output = Command::new("sudo")
            .args(&["grep", "Accepted publickey", "/var/log/auth.log"])
            .output()
            .expect("Failed to read auth.log");

        if !output.status.success() {
            println!("No SSH connections found in auth.log");
            return Ok(());
        }

        let content = String::from_utf8_lossy(&output.stdout);
        let last_processed = self.get_last_processed_timestamp("auth_log")?;
        let mut latest_timestamp = None;

        for line in content.lines() {
            if let Some(connection) = self.parse_ssh_connection(line) {
                // Skip if we've already processed this timestamp
                if let Some(ref last) = last_processed {
                    if connection.timestamp <= *last {
                        continue;
                    }
                }

                self.insert_ssh_connection(&connection)?;
                latest_timestamp = Some(connection.timestamp.clone());
            }
        }

        if let Some(timestamp) = latest_timestamp {
            self.update_last_processed_timestamp("auth_log", &timestamp)?;
        }

        Ok(())
    }

    fn parse_ssh_connection(&self, line: &str) -> Option<SshConnection> {
        // Parse: 2025-09-05T18:06:21.139297-04:00 toddllm sshd[238384]: Accepted publickey for tdeshane from 192.168.68.144 port 53470
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 10 {
            return None;
        }

        let timestamp = parts[0].to_string();
        let username_idx = parts.iter().position(|&x| x == "for")?;
        let username = parts.get(username_idx + 1)?.to_string();
        
        let from_idx = parts.iter().position(|&x| x == "from")?;
        let source_ip = parts.get(from_idx + 1)?.to_string();
        
        let port_idx = parts.iter().position(|&x| x == "port")?;
        let source_port: u32 = parts.get(port_idx + 1)?.parse().ok()?;

        Some(SshConnection {
            timestamp,
            username,
            source_ip,
            source_port,
            session_id: None,
            terminal: None,
        })
    }

    fn parse_audit_logs(&mut self) -> Result<()> {
        println!("Parsing audit logs for user logins and command executions...");
        
        // Parse USER_LOGIN events (last 7 days)
        let output = Command::new("sudo")
            .args(&["ausearch", "-m", "USER_LOGIN", "-ts", "week-ago"])
            .output()
            .expect("Failed to read audit logs");

        if output.status.success() {
            let content = String::from_utf8_lossy(&output.stdout);
            self.parse_user_logins(&content)?;
        }

        // Parse command executions (last 7 days to capture more activity)  
        let output = Command::new("sudo")
            .args(&["ausearch", "-k", "bash_execution", "-ts", "week-ago"])
            .output()
            .expect("Failed to read audit logs");

        if output.status.success() {
            let content = String::from_utf8_lossy(&output.stdout);
            self.parse_command_executions(&content)?;
        }

        // Also parse sudo commands from auth.log for additional activity
        self.parse_sudo_commands()?;

        Ok(())
    }

    fn parse_sudo_commands(&mut self) -> Result<()> {
        println!("Parsing sudo commands from auth.log...");
        
        let output = Command::new("sudo")
            .args(&["grep", "sudo:", "/var/log/auth.log"])
            .output()
            .expect("Failed to read auth.log for sudo commands");

        if !output.status.success() {
            println!("No sudo commands found in auth.log");
            return Ok(());
        }

        let content = String::from_utf8_lossy(&output.stdout);
        let last_processed = self.get_last_processed_timestamp("sudo_commands")?;
        let mut latest_timestamp = None;

        for line in content.lines() {
            if let Some(sudo_cmd) = self.parse_sudo_command_line(line) {
                // Skip if we've already processed this timestamp
                if let Some(ref last) = last_processed {
                    if sudo_cmd.timestamp <= *last {
                        continue;
                    }
                }

                self.insert_command(&sudo_cmd)?;
                latest_timestamp = Some(sudo_cmd.timestamp.clone());
            }
        }

        if let Some(timestamp) = latest_timestamp {
            self.update_last_processed_timestamp("sudo_commands", &timestamp)?;
        }

        Ok(())
    }

    fn parse_sudo_command_line(&self, line: &str) -> Option<CommandExecution> {
        // Parse: 2025-09-03T12:37:20.475256-04:00 toddllm sudo: czdeshane : PWD=/home/czdeshane ; USER=root ; COMMAND=/usr/bin/whoami
        if !line.contains("sudo:") || !line.contains("COMMAND=") {
            return None;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            return None;
        }

        let timestamp = parts[0].to_string();
        
        // Find the username between "sudo:" and ":"
        let sudo_idx = line.find("sudo:")?;
        let after_sudo = &line[sudo_idx + 5..];
        let colon_idx = after_sudo.find(" :")?;
        let username = after_sudo[..colon_idx].trim().to_string();

        // Extract working directory
        let pwd_start = line.find("PWD=")?;
        let pwd_end = line[pwd_start..].find(" ;")?;
        let working_directory = line[pwd_start + 4..pwd_start + pwd_end].to_string();

        // Extract command
        let cmd_start = line.find("COMMAND=")?;
        let command = line[cmd_start + 8..].to_string();

        Some(CommandExecution {
            timestamp,
            session_id: None,
            username,
            command,
            working_directory,
            pid: 0,
        })
    }

    fn parse_user_logins(&mut self, content: &str) -> Result<()> {
        // Update SSH connections with session IDs from USER_LOGIN events
        // This links auth.log entries with audit session IDs
        for block in content.split("----\n") {
            if block.trim().is_empty() {
                continue;
            }
            
            if let Some(login_info) = self.parse_user_login_block(block) {
                // Update existing SSH connection with session info
                self.update_ssh_connection_with_session(&login_info)?;
            }
        }
        Ok(())
    }

    fn parse_user_login_block(&self, block: &str) -> Option<(String, String, String, String)> {
        let mut timestamp = None;
        let mut session_id = None;
        let mut source_ip = None;
        let mut terminal = None;

        for line in block.lines() {
            if line.starts_with("time->") {
                timestamp = Some(line.replace("time->", "").trim().to_string());
            } else if line.contains("ses=") && line.contains("addr=") {
                // Parse: msg='op=login id=1000 exe="/usr/sbin/sshd" hostname=192.168.68.144 addr=192.168.68.144 terminal=/dev/pts/0 res=success'
                if let Some(ses_start) = line.find("ses=") {
                    if let Some(ses_end) = line[ses_start + 4..].find(' ') {
                        session_id = Some(line[ses_start + 4..ses_start + 4 + ses_end].to_string());
                    }
                }
                
                if let Some(addr_start) = line.find("addr=") {
                    if let Some(addr_end) = line[addr_start + 5..].find(' ') {
                        source_ip = Some(line[addr_start + 5..addr_start + 5 + addr_end].to_string());
                    }
                }

                if let Some(term_start) = line.find("terminal=") {
                    if let Some(term_end) = line[term_start + 9..].find(' ') {
                        terminal = Some(line[term_start + 9..term_start + 9 + term_end].to_string());
                    }
                }
            }
        }

        if let (Some(ts), Some(sid), Some(ip), Some(term)) = (timestamp, session_id, source_ip, terminal) {
            Some((ts, sid, ip, term))
        } else {
            None
        }
    }

    fn parse_command_executions(&mut self, content: &str) -> Result<()> {
        let last_processed = self.get_last_processed_timestamp("commands")?;
        let mut latest_timestamp = None;

        for block in content.split("----\n") {
            if block.trim().is_empty() {
                continue;
            }

            if let Some(cmd) = self.parse_command_block(block) {
                if let Some(ref last) = last_processed {
                    if cmd.timestamp <= *last {
                        continue;
                    }
                }

                self.insert_command(&cmd)?;
                latest_timestamp = Some(cmd.timestamp.clone());
            }
        }

        if let Some(timestamp) = latest_timestamp {
            self.update_last_processed_timestamp("commands", &timestamp)?;
        }

        Ok(())
    }

    fn parse_command_block(&self, block: &str) -> Option<CommandExecution> {
        let mut timestamp = None;
        let mut session_id = None;
        let mut username = None;
        let mut command = None;
        let mut working_directory = None;
        let mut pid = None;
        let mut execve_args = Vec::new();

        for line in block.lines() {
            if line.starts_with("time->") {
                timestamp = Some(line.replace("time->", "").trim().to_string());
            } else if line.contains("type=PROCTITLE") && line.contains("proctitle=") {
                // Extract hex-encoded command
                if let Some(start) = line.find("proctitle=") {
                    let hex_cmd = &line[start + 10..];
                    command = self.decode_hex_command(hex_cmd);
                }
            } else if line.contains("type=EXECVE") {
                // Extract command arguments as fallback
                let mut arg_num = 0;
                while let Some(start) = line.find(&format!("a{}=", arg_num)) {
                    if let Some(quote_start) = line[start..].find('"') {
                        if let Some(quote_end) = line[start + quote_start + 1..].find('"') {
                            let arg = line[start + quote_start + 1..start + quote_start + 1 + quote_end].to_string();
                            execve_args.push(arg);
                        }
                    }
                    arg_num += 1;
                }
            } else if line.contains("type=CWD") && line.contains("cwd=") {
                if let Some(start) = line.find("cwd=\"") {
                    if let Some(end) = line[start + 5..].find('"') {
                        working_directory = Some(line[start + 5..start + 5 + end].to_string());
                    }
                } else if let Some(start) = line.find("cwd=") {
                    if let Some(end) = line[start + 4..].find(' ') {
                        working_directory = Some(line[start + 4..start + 4 + end].to_string());
                    } else {
                        working_directory = Some(line[start + 4..].to_string());
                    }
                }
            } else if line.contains("type=SYSCALL") {
                // Extract session ID and user info
                if let Some(ses_start) = line.find("ses=") {
                    if let Some(ses_end) = line[ses_start + 4..].find(' ') {
                        session_id = Some(line[ses_start + 4..ses_start + 4 + ses_end].to_string());
                    }
                }
                
                if let Some(pid_start) = line.find("pid=") {
                    if let Some(pid_end) = line[pid_start + 4..].find(' ') {
                        pid = line[pid_start + 4..pid_start + 4 + pid_end].parse().ok();
                    }
                }

                if let Some(auid_start) = line.find("auid=") {
                    if let Some(auid_end) = line[auid_start + 5..].find(' ') {
                        let uid: u32 = line[auid_start + 5..auid_start + 5 + auid_end].parse().ok()?;
                        // Convert UID to username using system lookup
                        username = self.uid_to_username(uid);
                    }
                }
            }
        }

        // Use EXECVE args as fallback if PROCTITLE decode failed
        if command.is_none() || command.as_ref().unwrap().trim().is_empty() {
            if !execve_args.is_empty() {
                command = Some(execve_args.join(" "));
            }
        }

        if let (Some(ts), Some(user), Some(cmd)) = (timestamp, username, command) {
            Some(CommandExecution {
                timestamp: ts,
                session_id,
                username: user,
                command: cmd,
                working_directory: working_directory.unwrap_or_else(|| "unknown".to_string()),
                pid: pid.unwrap_or(0),
            })
        } else {
            None
        }
    }

    fn decode_hex_command(&self, hex: &str) -> Option<String> {
        let mut result = Vec::new();
        let mut i = 0;
        let chars: Vec<char> = hex.chars().collect();
        
        while i + 1 < chars.len() {
            let hex_byte = format!("{}{}", chars[i], chars[i + 1]);
            if let Ok(byte) = u8::from_str_radix(&hex_byte, 16) {
                if byte == 0 {
                    result.push(b' '); // Replace null bytes with spaces
                } else {
                    result.push(byte);
                }
            }
            i += 2;
        }

        String::from_utf8(result).ok().map(|s| s.trim().to_string())
    }

    fn insert_ssh_connection(&self, conn: &SshConnection) -> Result<()> {
        self.db.execute(
            "INSERT INTO ssh_connections (timestamp, username, source_ip, source_port, session_id, terminal)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                conn.timestamp,
                conn.username,
                conn.source_ip,
                conn.source_port,
                conn.session_id,
                conn.terminal
            ],
        )?;
        Ok(())
    }

    fn insert_command(&self, cmd: &CommandExecution) -> Result<()> {
        self.db.execute(
            "INSERT INTO commands (timestamp, session_id, username, command, working_directory, pid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                cmd.timestamp,
                cmd.session_id,
                cmd.username,
                cmd.command,
                cmd.working_directory,
                cmd.pid
            ],
        )?;
        Ok(())
    }

    fn update_ssh_connection_with_session(&self, login_info: &(String, String, String, String)) -> Result<()> {
        let (timestamp, session_id, source_ip, terminal) = login_info;
        
        self.db.execute(
            "UPDATE ssh_connections SET session_id = ?1, terminal = ?2 
             WHERE source_ip = ?3 AND datetime(timestamp) >= datetime(?4, '-5 minutes')",
            params![session_id, terminal, source_ip, timestamp],
        )?;
        Ok(())
    }

    fn update_database(&mut self) -> Result<()> {
        println!("Updating SSH tracking database...");
        self.parse_auth_log()?;
        self.parse_audit_logs()?;
        println!("Database updated successfully!");
        Ok(())
    }

    fn query_recent_activity(&self, hours: u32) -> Result<()> {
        println!("\n=== Recent SSH Activity (last {} hours) ===", hours);
        
        let mut stmt = self.db.prepare(
            "SELECT timestamp, username, source_ip, source_port, terminal
             FROM ssh_connections 
             WHERE datetime(timestamp) >= datetime('now', '-{} hours')
             ORDER BY timestamp DESC"
        )?;

        let connection_iter = stmt.query_map([hours.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, u32>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;

        for connection in connection_iter {
            let (timestamp, username, source_ip, source_port, terminal) = connection?;
            println!("{}: {} from {}:{} -> {}", 
                timestamp, username, source_ip, source_port, 
                terminal.unwrap_or_else(|| "?".to_string()));
        }

        Ok(())
    }
}

fn main() -> Result<()> {
    let mut tracker = SshTracker::new("ssh_tracking.db")?;
    
    // Always update with latest data on run
    tracker.update_database()?;
    
    // Show recent activity
    tracker.query_recent_activity(24)?;

    Ok(())
}