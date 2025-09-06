use std::env;
use std::process::Command;
use std::thread;
use std::time::Duration;
use rusqlite::{Connection, Result};

struct SshQuery {
    db: Connection,
}

impl SshQuery {
    fn new(db_path: &str) -> Result<Self> {
        let db = Connection::open(db_path)?;
        Ok(SshQuery { db })
    }

    fn update_database(&self) -> Result<()> {
        println!("🔄 Updating database with latest logs...");
        let output = Command::new("./target/debug/ssh-tracker")
            .output()
            .expect("Failed to run ssh-tracker");
        
        if !output.status.success() {
            println!("⚠️  Warning: ssh-tracker update had issues");
        } else {
            println!("✅ Database updated successfully");
        }
        Ok(())
    }

    fn show_recent_connections(&self, hours: u32) -> Result<()> {
        println!("🔗 SSH Connections (last {} hours)", hours);
        println!("{}", "─".repeat(60));
        
        let mut stmt = self.db.prepare(
            "SELECT timestamp, username, source_ip, source_port, terminal, session_id
             FROM ssh_connections 
             WHERE datetime(timestamp) >= datetime('now', 'localtime', ? || ' hours')
             ORDER BY timestamp DESC"
        )?;

        let rows = stmt.query_map([format!("-{}", hours)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, u32>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
            ))
        })?;

        let mut count = 0;
        for row in rows {
            let (timestamp, username, source_ip, source_port, terminal, session_id) = row?;
            let time_short = timestamp.split('T').nth(1).unwrap_or(&timestamp)[..8].to_string();
            let date_short = timestamp.split('T').nth(0).unwrap_or(&timestamp);
            
            println!("📅 {} ⏰ {} | 👤 {} from 🌐 {}:{}", 
                date_short, time_short, username, source_ip, source_port);
            println!("   └─ Terminal: {} | Session: {}", 
                terminal.unwrap_or_else(|| "unknown".to_string()),
                session_id.unwrap_or_else(|| "none".to_string()));
            count += 1;
        }
        
        if count == 0 {
            println!("   No SSH connections found in the last {} hours", hours);
        } else {
            println!("\n📊 Total: {} connections", count);
        }
        Ok(())
    }

    fn show_commands_by_user(&self, username: &str, hours: u32) -> Result<()> {
        println!("💻 Commands by {} (last {} hours)", username, hours);
        println!("{}", "─".repeat(60));
        
        let mut stmt = self.db.prepare(
            "SELECT timestamp, command, working_directory, session_id
             FROM commands 
             WHERE username = ?
             ORDER BY rowid DESC
             LIMIT 50"
        )?;

        let rows = stmt.query_map([username], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })?;

        let mut count = 0;
        for row in rows {
            let (timestamp, command, working_directory, session_id) = row?;
            let time_short = if timestamp.contains('T') {
                timestamp.split('T').nth(1).unwrap_or(&timestamp)[..8].to_string()
            } else {
                timestamp.split_whitespace().nth(3).unwrap_or("??:??:??").to_string()
            };
            let date_short = if timestamp.contains('T') {
                timestamp.split('T').nth(0).unwrap_or(&timestamp).to_string()
            } else {
                timestamp.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
            };
            
            let short_cmd = if command.len() > 60 {
                format!("{}...", &command[..60])
            } else {
                command
            };
            
            println!("📅 {} ⏰ {} | 📁 {}", date_short, time_short, working_directory);
            println!("   └─ 🔧 {}", short_cmd);
            count += 1;
        }
        
        if count == 0 {
            println!("   No commands found for user {} in the last {} hours", username, hours);
        } else {
            println!("\n📊 Total: {} commands", count);
        }
        Ok(())
    }

    fn show_luanti_activity(&self, hours: u32) -> Result<()> {
        println!("🎮 Luanti/Minetest Activity (last {} hours)", hours);
        println!("{}", "─".repeat(60));
        
        let mut stmt = self.db.prepare(
            "SELECT timestamp, username, command, working_directory, session_id
             FROM commands 
             WHERE (command LIKE '%luanti%' OR command LIKE '%minetest%' OR working_directory LIKE '%luanti%' OR working_directory LIKE '%minetest%')
             AND datetime(timestamp) >= datetime('now', 'localtime', ? || ' hours')
             ORDER BY timestamp DESC"
        )?;

        let rows = stmt.query_map([format!("-{}", hours)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;

        let mut count = 0;
        for row in rows {
            let (timestamp, username, command, working_directory, session_id) = row?;
            let time_short = if timestamp.contains('T') {
                timestamp.split('T').nth(1).unwrap_or(&timestamp)[..8].to_string()
            } else {
                timestamp.split_whitespace().nth(3).unwrap_or("??:??:??").to_string()
            };
            let date_short = if timestamp.contains('T') {
                timestamp.split('T').nth(0).unwrap_or(&timestamp).to_string()
            } else {
                timestamp.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
            };
            
            let short_cmd = if command.len() > 50 {
                format!("{}...", &command[..50])
            } else {
                command
            };
            
            println!("📅 {} ⏰ {} | 👤 {} | 📁 {}", date_short, time_short, username, working_directory);
            println!("   └─ 🎮 {}", short_cmd);
            count += 1;
        }
        
        if count == 0 {
            println!("   No Luanti/Minetest activity found in the last {} hours", hours);
        } else {
            println!("\n🎯 Total: {} Luanti/Minetest commands", count);
        }
        Ok(())
    }

    fn show_stats(&self) -> Result<()> {
        println!("📊 SSH Tracking Statistics");
        println!("{}", "═".repeat(60));
        
        // Connection stats
        let mut stmt = self.db.prepare("SELECT COUNT(*) FROM ssh_connections")?;
        let total_connections: u32 = stmt.query_row([], |row| row.get(0))?;
        println!("🔗 Total SSH connections: {}", total_connections);

        // Command stats  
        let mut stmt = self.db.prepare("SELECT COUNT(*) FROM commands")?;
        let total_commands: u32 = stmt.query_row([], |row| row.get(0))?;
        println!("💻 Total commands tracked: {}", total_commands);

        // Recent activity (24 hours)
        let mut stmt = self.db.prepare(
            "SELECT COUNT(*) FROM ssh_connections 
             WHERE datetime(timestamp) >= datetime('now', 'localtime', '-24 hours')"
        )?;
        let recent_connections: u32 = stmt.query_row([], |row| row.get(0))?;
        println!("📅 SSH connections (24h): {}", recent_connections);

        // Unique IPs
        let mut stmt = self.db.prepare("SELECT COUNT(DISTINCT source_ip) FROM ssh_connections")?;
        let unique_ips: u32 = stmt.query_row([], |row| row.get(0))?;
        println!("🌐 Unique source IPs: {}", unique_ips);

        // Top source IPs
        println!("\n🏆 Top Source IPs");
        println!("{}", "─".repeat(30));
        let mut stmt = self.db.prepare(
            "SELECT source_ip, COUNT(*) as count 
             FROM ssh_connections 
             GROUP BY source_ip 
             ORDER BY count DESC 
             LIMIT 5"
        )?;
        
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?))
        })?;

        for row in rows {
            let (ip, count) = row?;
            println!("   🌐 {} → {} connections", ip, count);
        }

        // Recent working directories
        println!("\n📁 Active Working Directories");
        println!("{}", "─".repeat(40));
        let mut stmt = self.db.prepare(
            "SELECT working_directory, COUNT(*) as count
             FROM commands 
             WHERE datetime(timestamp) >= datetime('now', 'localtime', '-24 hours')
             GROUP BY working_directory 
             ORDER BY count DESC 
             LIMIT 10"
        )?;
        
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?))
        })?;

        for row in rows {
            let (dir, count) = row?;
            println!("   📁 {} → {} commands", dir, count);
        }

        Ok(())
    }

    fn watch_commands(&self, username: Option<String>) -> Result<()> {
        let mut last_count = 0;
        let target_user = username.unwrap_or_else(|| "all users".to_string());
        
        println!("👀 Watching for new commands ({})", target_user);
        println!("Press Ctrl+C to stop watching");
        println!("{}", "═".repeat(50));

        loop {
            // Update database first
            let _ = self.update_database();

            // Query for latest commands
            let query = if target_user == "all users" {
                "SELECT COUNT(*) FROM commands"
            } else {
                "SELECT COUNT(*) FROM commands WHERE username = ?"
            };

            let mut stmt = self.db.prepare(query)?;
            let current_count: u32 = if target_user == "all users" {
                stmt.query_row([], |row| row.get(0))?
            } else {
                stmt.query_row([&target_user], |row| row.get(0))?
            };

            if current_count > last_count {
                let new_commands = current_count - last_count;
                println!("🆕 {} new command(s) detected! (Total: {})", new_commands, current_count);
                
                // Show the latest commands
                let latest_query = if target_user == "all users" {
                    "SELECT timestamp, username, command, working_directory FROM commands ORDER BY rowid DESC LIMIT ?"
                } else {
                    "SELECT timestamp, username, command, working_directory FROM commands WHERE username = ? ORDER BY rowid DESC LIMIT ?"
                };

                let mut latest_stmt = self.db.prepare(latest_query)?;
                
                // Get latest commands
                if target_user == "all users" {
                    let latest_rows = latest_stmt.query_map([new_commands], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                        ))
                    })?;

                    for row in latest_rows {
                        let (timestamp, username, command, working_directory) = row?;
                        let time_short = if timestamp.contains('T') {
                            timestamp.split('T').nth(1).unwrap_or(&timestamp)[..8].to_string()
                        } else {
                            timestamp.split_whitespace().nth(3).unwrap_or("??:??:??").to_string()
                        };
                        
                        let short_cmd = if command.len() > 50 {
                            format!("{}...", &command[..50])
                        } else {
                            command
                        };
                        
                        println!("   ⏰ {} | 👤 {} | 📁 {}", time_short, username, working_directory);
                        println!("      └─ 🔧 {}", short_cmd);
                    }
                } else {
                    let latest_rows = latest_stmt.query_map([&target_user, &new_commands.to_string()], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                        ))
                    })?;

                    for row in latest_rows {
                        let (timestamp, username, command, working_directory) = row?;
                        let time_short = if timestamp.contains('T') {
                            timestamp.split('T').nth(1).unwrap_or(&timestamp)[..8].to_string()
                        } else {
                            timestamp.split_whitespace().nth(3).unwrap_or("??:??:??").to_string()
                        };
                        
                        let short_cmd = if command.len() > 50 {
                            format!("{}...", &command[..50])
                        } else {
                            command
                        };
                        
                        println!("   ⏰ {} | 👤 {} | 📁 {}", time_short, username, working_directory);
                        println!("      └─ 🔧 {}", short_cmd);
                    }
                }

                println!("{}", "─".repeat(50));
                last_count = current_count;
            }

            thread::sleep(Duration::from_secs(5));
        }
    }
}

fn print_usage() {
    println!("🔍 SSH Query Tool");
    println!("{}", "═".repeat(50));
    println!("Usage: ssh-query [OPTIONS]");
    println!("");
    println!("📊 Query Options:");
    println!("  --connections [hours]     Show SSH connections (default: 24 hours)");
    println!("  --commands <user> [hours] Show commands by user (default: 24 hours)");
    println!("  --luanti [hours]          Show Luanti/Minetest activity (default: 24 hours)");
    println!("  --stats                   Show overall statistics");
    println!("  --watch [user]            Watch for new commands (all users or specific user)");
    println!("  --help                    Show this help message");
    println!("");
    println!("💡 Examples:");
    println!("  ssh-query --stats                    # Show overall statistics");
    println!("  ssh-query --connections 12           # SSH connections in last 12 hours");
    println!("  ssh-query --commands tdeshane 6      # tdeshane's commands in last 6 hours");
    println!("  ssh-query --luanti 48               # Luanti activity in last 48 hours");
    println!("  ssh-query --watch                   # Watch all new commands");
    println!("  ssh-query --watch czdeshane         # Watch czdeshane's commands only");
    println!("");
    println!("ℹ️  Database automatically updates with latest logs before each query.");
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    
    if args.len() < 2 {
        print_usage();
        return Ok(());
    }

    let query = SshQuery::new("ssh_tracking.db")?;

    // Auto-update database before queries (except for watch mode)
    if args[1] != "--watch" {
        query.update_database()?;
    }

    match args[1].as_str() {
        "--stats" => {
            query.show_stats()?;
        },
        "--connections" => {
            let hours = if args.len() > 2 {
                args[2].parse().unwrap_or(24)
            } else {
                24
            };
            query.show_recent_connections(hours)?;
        },
        "--commands" => {
            if args.len() < 3 {
                println!("❌ Error: --commands requires a username");
                println!("💡 Example: ssh-query --commands tdeshane");
                return Ok(());
            }
            let username = &args[2];
            let hours = if args.len() > 3 {
                args[3].parse().unwrap_or(24)
            } else {
                24
            };
            query.show_commands_by_user(username, hours)?;
        },
        "--luanti" => {
            let hours = if args.len() > 2 {
                args[2].parse().unwrap_or(24)
            } else {
                24
            };
            query.show_luanti_activity(hours)?;
        },
        "--watch" => {
            let target_user = if args.len() > 2 {
                Some(args[2].clone())
            } else {
                None
            };
            query.watch_commands(target_user)?;
        },
        "--help" => {
            print_usage();
        },
        _ => {
            println!("❌ Unknown option: {}", args[1]);
            print_usage();
        }
    }

    Ok(())
}