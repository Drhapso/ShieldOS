use crate::config::IntelKeysConfig;
use crate::http::WinHttpClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_LLM_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiExplanation {
    pub backend: String,
    pub target_summary: String,
    pub risk_assessment: String,
    pub false_positive_likelihood: String,
    pub reasoning: String,
    pub recommended_actions: Vec<String>,
}

/// Produces an on-demand AI triage explanation for any redacted ShieldOS scan report (`file`, `url`, `quick-scan`).
///
/// Privacy-by-design: never uploads local binaries; only redacted telemetry JSON is sent if
/// an external/local LLM endpoint (`Gemini`, `OpenAI`, or `Ollama`) is configured or reachable.
/// Automatically falls back to deterministic local analyst heuristics when offline.
pub fn explain_report(
    keys: &IntelKeysConfig,
    target_kind: &str,
    report_json: &Value,
    offline: bool,
) -> AiExplanation {
    let summary = build_redacted_summary(target_kind, report_json);

    if !offline {
        if let Some(ref api_key) = keys.gemini_api_key
            && let Some(exp) = query_gemini(api_key, target_kind, &summary)
        {
            return exp;
        }
        if let Some(ref api_key) = keys.openai_api_key
            && let Some(exp) = query_openai(api_key, target_kind, &summary)
        {
            return exp;
        }
        if let Some(exp) = query_ollama(keys, target_kind, &summary) {
            return exp;
        }
    }

    build_local_ai_explanation(target_kind, &summary)
}

/// Extracts only non-sensitive metadata and threat telemetry so binaries are never exposed.
pub fn build_redacted_summary(target_kind: &str, report: &Value) -> Value {
    let mut findings = Vec::new();
    if let Some(arr) = report["findings"].as_array() {
        for f in arr.iter().take(12) {
            findings.push(json!({
                "rule_id": f["rule_id"],
                "category": f["category"],
                "severity": f["severity"],
                "score": f["score"],
                "description": f["description"],
                "evidence": f["evidence"],
            }));
        }
    }

    let mut flagged_binaries = Vec::new();
    if let Some(arr) = report["binary_reports"].as_array() {
        for b in arr.iter().take(12) {
            let v = b["verdict"].as_str().unwrap_or("");
            if v == "Malicious" || v == "Suspicious" {
                flagged_binaries.push(json!({
                    "path": b["path"],
                    "verdict": v,
                    "risk_score": b["risk_score"],
                    "findings": b["findings"],
                    "mitre_ttps": b["intel"]["mitre_ttps"],
                }));
            }
        }
    }

    let mut matched_sources = Vec::new();
    if let Some(arr) = report["intel"]["repository_matches"].as_array() {
        for m in arr {
            let st = m["status"].as_str().unwrap_or("");
            if st == "Malicious" || st == "Suspicious" || st == "Clean" {
                matched_sources.push(json!({
                    "source": m["source"],
                    "status": st,
                    "details": m["details"],
                }));
            }
        }
    }

    json!({
        "target_kind": target_kind,
        "path": report.get("path").or_else(|| report.get("url")),
        "sha256": report.get("sha256"),
        "verdict": report.get("verdict"),
        "risk_score": report.get("risk_score"),
        "entropy": report.get("entropy"),
        "pe_authenticode": report["pe"].get("has_authenticode_table"),
        "pe_rwx_sections": report["pe"].get("rwx_sections"),
        "pe_import_clusters": report["pe"].get("import_clusters"),
        "reliability_score": report["intel"].get("reliability_score"),
        "mitre_ttps": report["intel"].get("mitre_ttps"),
        "matched_sources": matched_sources,
        "findings": findings,
        "runtime_alerts": report.get("runtime_alerts"),
        "flagged_binaries": flagged_binaries,
        "malicious_count": report.get("malicious_count"),
        "suspicious_count": report.get("suspicious_count"),
    })
}

fn triage_system_prompt() -> &'static str {
    "Eres el analista de ciberseguridad integrado de ShieldOS. Analiza UNICAMENTE el JSON resumido (sin binarios) y responde estrictamente en JSON valido con las claves: risk_assessment (string breve en espanol), false_positive_likelihood ('Bajo' | 'Medio' | 'Alto' | 'Despreciable'), reasoning (explicacion tecnica clara de 2-4 frases en espanol), recommended_actions (array de 2-4 acciones concretas en espanol)."
}

fn parse_llm_json_response(backend: &str, target_summary: String, raw_text: &str) -> Option<AiExplanation> {
    let trimmed = raw_text
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    let v: Value = serde_json::from_str(trimmed).ok()?;
    let actions = v["recommended_actions"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    Some(AiExplanation {
        backend: backend.into(),
        target_summary,
        risk_assessment: v["risk_assessment"]
            .as_str()
            .unwrap_or("Evaluación completada.")
            .into(),
        false_positive_likelihood: v["false_positive_likelihood"]
            .as_str()
            .unwrap_or("Medio")
            .into(),
        reasoning: v["reasoning"].as_str().unwrap_or("").into(),
        recommended_actions: actions,
    })
}

fn query_gemini(api_key: &str, target_kind: &str, summary: &Value) -> Option<AiExplanation> {
    let client = WinHttpClient::with_timeout_ms(8000);
    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}"
    );
    let body = json!({
        "systemInstruction": { "parts": [{ "text": triage_system_prompt() }] },
        "contents": [{ "parts": [{ "text": summary.to_string() }] }],
        "generationConfig": { "responseMimeType": "application/json", "temperature": 0.2 }
    });
    let payload = serde_json::to_vec(&body).ok()?;
    let resp = client
        .post(&url, &[("Content-Type", "application/json")], &payload, MAX_LLM_BYTES)
        .ok()?;
    if resp.status != 200 {
        return None;
    }
    let parsed: Value = serde_json::from_slice(&resp.body).ok()?;
    let text = parsed["candidates"][0]["content"]["parts"][0]["text"].as_str()?;
    parse_llm_json_response("gemini-2.5-flash", format_target_label(target_kind, summary), text)
}

fn query_openai(api_key: &str, target_kind: &str, summary: &Value) -> Option<AiExplanation> {
    let client = WinHttpClient::with_timeout_ms(8000);
    let auth = format!("Bearer {api_key}");
    let body = json!({
        "model": "gpt-4o-mini",
        "temperature": 0.2,
        "response_format": { "type": "json_object" },
        "messages": [
            { "role": "system", "content": triage_system_prompt() },
            { "role": "user", "content": summary.to_string() }
        ]
    });
    let payload = serde_json::to_vec(&body).ok()?;
    let resp = client
        .post(
            "https://api.openai.com/v1/chat/completions",
            &[("Authorization", auth.as_str()), ("Content-Type", "application/json")],
            &payload,
            MAX_LLM_BYTES,
        )
        .ok()?;
    if resp.status != 200 {
        return None;
    }
    let parsed: Value = serde_json::from_slice(&resp.body).ok()?;
    let text = parsed["choices"][0]["message"]["content"].as_str()?;
    parse_llm_json_response("gpt-4o-mini", format_target_label(target_kind, summary), text)
}

fn query_ollama(keys: &IntelKeysConfig, target_kind: &str, summary: &Value) -> Option<AiExplanation> {
    let base = keys
        .ollama_url
        .as_deref()
        .unwrap_or("http://127.0.0.1:11434")
        .trim_end_matches('/');

    // Fast probe so absent Ollama fails in <= 700ms instead of stalling UI/CLI
    let probe = WinHttpClient::with_timeout_ms(700);
    let tags_resp = probe.get(&format!("{base}/api/tags"), &[], MAX_LLM_BYTES).ok()?;
    if tags_resp.status != 200 {
        return None;
    }
    let model = keys.ollama_model.clone().unwrap_or_else(|| {
        serde_json::from_slice::<Value>(&tags_resp.body)
            .ok()
            .and_then(|j| j["models"][0]["name"].as_str().map(String::from))
            .unwrap_or_else(|| "llama3.2".into())
    });

    let client = WinHttpClient::with_timeout_ms(12000);
    let body = json!({
        "model": model,
        "stream": false,
        "format": "json",
        "messages": [
            { "role": "system", "content": triage_system_prompt() },
            { "role": "user", "content": summary.to_string() }
        ]
    });
    let payload = serde_json::to_vec(&body).ok()?;
    let resp = client
        .post(
            &format!("{base}/api/chat"),
            &[("Content-Type", "application/json")],
            &payload,
            MAX_LLM_BYTES,
        )
        .ok()?;
    if resp.status != 200 {
        return None;
    }
    let parsed: Value = serde_json::from_slice(&resp.body).ok()?;
    let text = parsed["message"]["content"].as_str()?;
    parse_llm_json_response(&format!("ollama:{model}"), format_target_label(target_kind, summary), text)
}

fn format_target_label(target_kind: &str, summary: &Value) -> String {
    if let Some(p) = summary["path"].as_str() {
        format!("{target_kind}: {p}")
    } else {
        target_kind.to_string()
    }
}

/// Built-in zero-latency deterministic analyst used offline or when no LLM endpoint is configured.
pub fn build_local_ai_explanation(target_kind: &str, summary: &Value) -> AiExplanation {
    let target_summary = format_target_label(target_kind, summary);
    let text_blob = summary.to_string().to_ascii_lowercase();
    let verdict = summary["verdict"].as_str().unwrap_or("Unknown");
    let score = summary["risk_score"].as_u64().unwrap_or(0);
    let mal_cnt = summary["malicious_count"].as_u64().unwrap_or(0);
    let susp_cnt = summary["suspicious_count"].as_u64().unwrap_or(0);

    let has_miner = text_blob.contains("heur-miner-cmd-001")
        || text_blob.contains("sig-miner-")
        || text_blob.contains("t1496");
    let has_repo_mal = text_blob.contains("rule-intel-live-003") && text_blob.contains("\"status\":\"malicious\"")
        || text_blob.contains("rule-intel-hash-001")
        || text_blob.contains("rule-intel-ioc-002");
    let is_chromium_sandbox = (text_blob.contains("msedge.exe")
        || text_blob.contains("brave.exe")
        || text_blob.contains("chrome.exe"))
        && text_blob.contains("heur-api-inject-003")
        && !has_repo_mal
        && !has_miner;
    let is_temp_updater = text_blob.contains("codesetup-stable")
        || (text_blob.contains("heur-proc-temp-001") && !has_miner && !has_repo_mal);
    let has_url_ai = text_blob.contains("ai-url-typo-002") || text_blob.contains("ai-url-dga-001");

    if has_miner {
        return AiExplanation {
            backend: "local-ai-analyst".into(),
            target_summary,
            risk_assessment: "Riesgo CRÍTICO de criptominería / secuestro de CPU (MITRE T1496).".into(),
            false_positive_likelihood: "Bajo".into(),
            reasoning: "Se detectaron indicadores activos de minería (parámetros Stratum/RandomX/XMRig o IoCs de pools) en ejecución o binarios asociados.".into(),
            recommended_actions: vec![
                "Finalizar el proceso o servicio sospechoso inmediatamente.".into(),
                "Cuarentenar el ejecutable origen con `shieldos quarantine`.".into(),
                "Revisar tareas programadas y claves `Run` del registro.".into(),
            ],
        };
    }

    if has_repo_mal || verdict == "Malicious" || mal_cnt > 0 {
        return AiExplanation {
            backend: "local-ai-analyst".into(),
            target_summary,
            risk_assessment: format!("Amenaza confirmada o de alto riesgo (veredicto {verdict}, score {score}/100)."),
            false_positive_likelihood: "Bajo".into(),
            reasoning: "Múltiples indicadores estáticos/heurísticos o repositorios públicos (MalwareBazaar/VirusTotal/URLhaus/ThreatFox) coinciden con malware conocido.".into(),
            recommended_actions: vec![
                "No ejecutar ni abrir el artefacto o enlace detectado.".into(),
                "Enviar el archivo a cuarentena cifrada ChaCha20-Poly1305.".into(),
                "Ejecutar `shieldos quick-scan --human` para descartar persistencia activa.".into(),
            ],
        };
    }

    if is_chromium_sandbox && susp_cnt <= 2 {
        return AiExplanation {
            backend: "local-ai-analyst".into(),
            target_summary,
            risk_assessment: "Señal heurística esperada por arquitectura multi-proceso de navegador.".into(),
            false_positive_likelihood: "Alto".into(),
            reasoning: "Navegadores basados en Chromium (Edge/Brave/Chrome) importan APIs de creación de procesos/memoria (`VirtualAllocEx`, `WriteProcessMemory`) para su sandbox interno, sin coincidencias maliciosas en repositorios.".into(),
            recommended_actions: vec![
                "Mantener sin acción si el binario reside en `Program Files` y está actualizado.".into(),
                "Verificar firma digital Microsoft/Brave en caso de duda.".into(),
            ],
        };
    }

    if has_url_ai {
        return AiExplanation {
            backend: "local-ai-analyst".into(),
            target_summary,
            risk_assessment: "Enlace sospechoso por patrón léxico DGA o suplantación de marca (Phishing AI).".into(),
            false_positive_likelihood: "Medio".into(),
            reasoning: "El clasificador léxico detectó alta entropía algorítmica o similitud engañosa con una marca conocida fuera de su dominio oficial.".into(),
            recommended_actions: vec![
                "Evitar ingresar credenciales o descargar ejecutables desde este dominio.".into(),
                "Verificar manualmente el dominio raíz antes de abrir el enlace.".into(),
            ],
        };
    }

    if is_temp_updater || verdict == "Suspicious" || susp_cnt > 0 {
        return AiExplanation {
            backend: "local-ai-analyst".into(),
            target_summary,
            risk_assessment: format!("Alerta preventiva / riesgo moderado (score {score}/100, sospechosos {susp_cnt})."),
            false_positive_likelihood: "Medio".into(),
            reasoning: "Se observó ejecución desde carpeta temporal (`Temp`) o heurísticas PE sin confirmación maliciosa directa en repositorios públicos; común en instaladores o actualizadores temporales.".into(),
            recommended_actions: vec![
                "Confirmar si estás instalando o actualizando una aplicación legítima (ej. VS Code).".into(),
                "Si el proceso persiste tras reiniciar o no lo reconoces, aíslalo en cuarentena.".into(),
            ],
        };
    }

    AiExplanation {
        backend: "local-ai-analyst".into(),
        target_summary,
        risk_assessment: "Limpio — sin señales maliciosas activas ni coincidencias en bases de amenazas.".into(),
        false_positive_likelihood: "Despreciable".into(),
        reasoning: "Tanto el motor heurístico/ML local como los feeds de inteligencia consultados no reportan actividad maliciosa ni anomalías de comportamiento.".into(),
        recommended_actions: vec![
            "No requiere acción correctiva.".into(),
            "Mantener activo el servicio de monitoreo en tiempo real para protección continua.".into(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_triage_distinguishes_miner_from_browser_sandbox() {
        let keys = IntelKeysConfig::default();
        let miner_report = json!({
            "path": "C:\\Temp\\worker.exe",
            "verdict": "Malicious",
            "risk_score": 85,
            "findings": [{ "rule_id": "HEUR-MINER-CMD-001", "score": 85 }]
        });
        let exp = explain_report(&keys, "file", &miner_report, true);
        assert_eq!(exp.backend, "local-ai-analyst");
        assert_eq!(exp.false_positive_likelihood, "Bajo");

        let browser_report = json!({
            "path": "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
            "verdict": "Suspicious",
            "risk_score": 55,
            "findings": [{ "rule_id": "HEUR-API-INJECT-003", "score": 40 }]
        });
        let exp_b = explain_report(&keys, "file", &browser_report, true);
        assert_eq!(exp_b.false_positive_likelihood, "Alto");
    }
}
