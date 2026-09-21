//! Serveur MCP du morph SSH.
//!
//! Aucun outil ne prend de secret : on désigne une machine par son
//! identifiant, et le mot de passe ou la clé restent dans le registre privé du
//! morph. Un secret passé en argument d'outil entrerait dans la conversation.
use locaryn_plugin_ssh::{
    add_server, list_servers, probe_server, remove_server, request_access, set_access, ssh_exec,
    ssh_upload, trust_host_key, SshExecRequest, SshUploadRequest, StoredServer,
};
use serde_json::{json, Value};
use std::io::Write;
use tokio::io::{AsyncBufReadExt, BufReader};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[tokio::main]
async fn main() {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(request) => handle_request(request).await,
            Err(error) => error_response(Value::Null, -32700, format!("JSON invalide : {error}")),
        };
        if let Ok(serialized) = serde_json::to_string(&response) {
            println!("{serialized}");
            let _ = std::io::stdout().flush();
        }
    }
}

async fn handle_request(request: Value) -> Value {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match method {
        "initialize" => success(
            id,
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "plugin-ssh", "version": VERSION }
            }),
        ),
        "tools/list" => success(id, tools_list()),
        "tools/call" => {
            let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(name, args).await {
                Ok(value) => success(id, text_content(value)),
                Err(error) => error_response(id, -32000, error),
            }
        }
        notification if notification.starts_with("notifications/") => Value::Null,
        _ => error_response(id, -32601, format!("méthode MCP inconnue : {method}")),
    }
}

fn tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "list_servers",
                "description": "Les machines enregistrées dans ce morph : identifiant, hôte,                                 utilisateur, description, si vous y avez accès (`agent_access`) et si la clé d hôte est déjà épinglée. Une machine sans accès est visible mais fermée : utilisez `request_access`. Aucun secret n est rendu.",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "probe_server",
                "description": "Se connecte et rend ce que la machine permet : système, identité,                                 lecture, écriture, sudo sans mot de passe. Le test d'écriture se                                 confine au dossier personnel et efface son fichier. Rend aussi                                 l'empreinte de la clé d'hôte ; `host_key_new` dit qu'elle n'est                                 pas encore épinglée.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "server_id": { "type": "string", "description": "Identifiant du serveur, tel que rendu par `list_servers`" }
                    },
                    "required": ["server_id"]
                }
            },
            {
                "name": "ssh_exec",
                "description": "Exécute une commande sur une machine enregistrée et rend sa sortie                                 et son code de retour. La commande part telle quelle ; le dossier                                 de travail, lui, est cité.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "server_id": { "type": "string", "description": "Identifiant du serveur, tel que rendu par `list_servers`" },
                        "command": { "type": "string", "description": "Commande shell à exécuter" },
                        "working_dir": { "type": "string", "description": "Dossier où se placer avant d'exécuter" }
                    },
                    "required": ["server_id", "command"]
                }
            },
            {
                "name": "request_access",
                "description": "Demande à la personne l'accès du modèle à une machine dont `agent_access` est faux. Cela n'accorde rien : la demande s'affiche dans le panneau du morph SSH, où la personne l'accepte ou non. Donnez un motif clair, puis attendez sa réponse avant de réessayer.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "server_id": { "type": "string", "description": "Identifiant du serveur, tel que rendu par `list_servers`" },
                        "reason": { "type": "string", "description": "Pourquoi le modèle a besoin de cette machine" }
                    },
                    "required": ["server_id", "reason"]
                }
            },
            {
                "name": "ssh_upload",
                "description": "Envoie un fichier de cet ordinateur (une archive .zip, une sauvegarde…) vers une machine distante, sans le charger en mémoire. Crée le dossier de destination. Refuse d'écraser un fichier existant sauf `overwrite`. Pour l'ouvrir ensuite, utilisez `ssh_exec` (par exemple `unzip`).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "server_id": { "type": "string", "description": "Identifiant du serveur, tel que rendu par `list_servers`" },
                        "local_path": { "type": "string", "description": "Chemin du fichier sur cet ordinateur" },
                        "remote_path": { "type": "string", "description": "Chemin complet du fichier sur la machine distante" },
                        "overwrite": { "type": "boolean", "description": "Écraser un fichier déjà présent (faux par défaut)" }
                    },
                    "required": ["server_id", "local_path", "remote_path"]
                }
            },
            {
                "name": "ui_add_server",
                "description": "Réservé au panneau du morph : ajoute une machine au registre.",
                "inputSchema": { "type": "object" }
            },
            {
                "name": "ui_remove_server",
                "description": "Réservé au panneau du morph : retire une machine du registre.",
                "inputSchema": { "type": "object", "properties": { "server_id": { "type": "string" } }, "required": ["server_id"] }
            },
            {
                "name": "ui_set_access",
                "description": "Réservé au panneau du morph : accorde ou retire l'accès du modèle à une machine.",
                "inputSchema": { "type": "object", "properties": { "server_id": { "type": "string" }, "granted": { "type": "boolean" } }, "required": ["server_id", "granted"] }
            },
            {
                "name": "trust_host_key",
                "description": "Épingle l'empreinte de clé d'hôte d'une machine. À n'appeler                                 qu'après avoir montré l'empreinte à la personne : c'est elle qui                                 décide de faire confiance. Une empreinte déjà épinglée ne peut pas                                 être remplacée par cet outil.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "server_id": { "type": "string" },
                        "fingerprint": { "type": "string", "description": "Empreinte SHA256:… telle que rendue par `probe_server`" }
                    },
                    "required": ["server_id", "fingerprint"]
                }
            }
        ]
    })
}

async fn call_tool(name: &str, args: Value) -> Result<Value, String> {
    let texte = |cle: &str| -> Result<String, String> {
        args.get(cle)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("Le paramètre « {cle} » manque."))
    };
    match name {
        "list_servers" => Ok(json!({ "servers": list_servers()? })),
        "probe_server" => Ok(json!(probe_server(&texte("server_id")?).await?)),
        "ssh_exec" => {
            let req: SshExecRequest = serde_json::from_value(args.clone())
                .map_err(|e| format!("Paramètres SSH invalides : {e}"))?;
            Ok(json!(ssh_exec(req).await?))
        }
        "request_access" => Ok(json!(request_access(
            &texte("server_id")?,
            &texte("reason")?
        )?)),
        "ssh_upload" => {
            let req: SshUploadRequest = serde_json::from_value(args.clone())
                .map_err(|e| format!("Paramètres d'envoi invalides : {e}"))?;
            Ok(json!(ssh_upload(req).await?))
        }
        "ui_add_server" => {
            let server: StoredServer = serde_json::from_value(args.clone())
                .map_err(|e| format!("Machine invalide : {e}"))?;
            Ok(json!(add_server(server)?))
        }
        "ui_remove_server" => {
            remove_server(&texte("server_id")?)?;
            Ok(json!({ "removed": true }))
        }
        "ui_set_access" => {
            let granted = args
                .get("granted")
                .and_then(Value::as_bool)
                .ok_or_else(|| "Le paramètre « granted » manque.".to_string())?;
            Ok(json!(set_access(&texte("server_id")?, granted)?))
        }
        "trust_host_key" => Ok(json!(
            trust_host_key(&texte("server_id")?, &texte("fingerprint")?).await?
        )),
        _ => Err(format!("Outil SSH inconnu : {name}")),
    }
}

fn text_content(value: Value) -> Value {
    json!({ "content": [{ "type": "text", "text": serde_json::to_string(&value).unwrap_or_else(|_| "{}".into()) }] })
}
fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}
fn error_response(id: Value, code: i64, message: String) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
