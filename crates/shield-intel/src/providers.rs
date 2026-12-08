use crate::config::IntelKeysConfig;
use crate::error::Result;
use crate::http::WinHttpClient;
use serde_json::Value;
use shield_engine::intel::{
    HashIntelRecord, IntelSourceCategory, IntelSourceId, IocIntelRecord, MatchStatus,
    RepositoryMatch, ThreatIntelFeedData,
};
use std::collections::HashMap;
use std::path::Path;

const MAX_LOOKUP_BYTES: usize = 512 * 1024;
const MAX_FEED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SyncSummary {
    pub hashes_synced: usize,
    pub iocs_synced: usize,
    pub cves_synced: usize,
    pub notes: Vec<String>,
}

/// Queries all configured live repository/sandbox/threat-intel APIs for `sha256` and `iocs`.
/// Only hashes and extracted IoCs are queried; local file contents are never uploaded.
pub fn query_live_sources(
    client: &WinHttpClient,
    keys: &IntelKeysConfig,
    sha256: &str,
    extracted_iocs: &[String],
) -> Vec<RepositoryMatch> {
    let mut results = Vec::new();

    results.push(query_virustotal(client, keys, sha256));
    results.push(query_malware_bazaar(client, keys, sha256));
    results.push(query_threatfox(client, keys, sha256, extracted_iocs));
    results.push(query_urlhaus(client, keys, sha256, extracted_iocs));
    results.push(query_otx(client, keys, sha256));
    results.push(query_hybrid_analysis(client, keys, sha256));
    results.push(query_triage(client, keys, sha256));
    results.push(query_anyrun(keys, sha256));
    results.push(query_joe_sandbox(keys, sha256));
    results.push(query_misp(client, keys, sha256));
    results.push(static_reference_entry(
        IntelSourceId::VirusShare,
        format!("https://virusshare.com/hash/{sha256}"),
        "Access-restricted sample archive; checked via local index/reference.",
    ));
    results.push(static_reference_entry(
        IntelSourceId::TheZoo,
        "https://github.com/ytisf/theZoo".into(),
        "Educational malware archive; checked via local feed.",
    ));

    results
}

/// Queries live repository/TI APIs for a copied or extracted URL (URLhaus, ThreatFox, OTX, VirusTotal, MISP).
pub fn query_live_url_sources(
    client: &WinHttpClient,
    keys: &IntelKeysConfig,
    url: &str,
) -> Vec<RepositoryMatch> {
    let mut results = Vec::new();
    let lower = url.trim().to_ascii_lowercase();
    let host = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();

    results.push(query_urlhaus_url(client, keys, url));
    results.push(query_threatfox(client, keys, url, &[url.to_string()]));
    let url_otx = query_otx_url(client, keys, url);
    if matches!(url_otx.status, MatchStatus::Malicious | MatchStatus::Suspicious | MatchStatus::Clean) {
        results.push(url_otx);
    } else {
        results.push(query_otx_domain(client, keys, &host));
    }
    results.push(query_virustotal_url(client, keys, url));
    results.push(query_misp(client, keys, url));
    results
}

fn query_otx_url(client: &WinHttpClient, keys: &IntelKeysConfig, raw_url: &str) -> RepositoryMatch {
    let ref_url = format!("https://otx.alienvault.com/indicator/url/{}", percent_encode(raw_url));
    let endpoint = format!(
        "https://otx.alienvault.com/api/v1/indicators/url/{}/general",
        percent_encode(raw_url)
    );
    let mut headers = Vec::new();
    if let Some(ref k) = keys.otx_api_key {
        headers.push(("X-OTX-API-KEY", k.as_str()));
    }
    match client.get(&endpoint, &headers, MAX_LOOKUP_BYTES) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::AlienVaultOtx, Some(ref_url), "Invalid JSON".into());
            };
            let pulses = json["pulse_info"]["count"].as_u64().unwrap_or(0);
            if has_otx_whitelist(&json) {
                RepositoryMatch {
                    source: IntelSourceId::AlienVaultOtx,
                    category: IntelSourceCategory::ThreatIntelligence,
                    status: MatchStatus::Clean,
                    confidence: 95,
                    malware_family: None,
                    detection_ratio: Some(format!("whitelisted ({pulses} pulses)")),
                    reference_url: Some(ref_url),
                    details: "OTX-validated popular/whitelisted domain.".into(),
                }
            } else if pulses > 0 {
                RepositoryMatch {
                    source: IntelSourceId::AlienVaultOtx,
                    category: IntelSourceCategory::ThreatIntelligence,
                    status: if pulses >= 2 {
                        MatchStatus::Malicious
                    } else {
                        MatchStatus::Suspicious
                    },
                    confidence: (75 + (pulses * 5).min(20)) as u8,
                    malware_family: None,
                    detection_ratio: Some(format!("{pulses} URL pulse(s)")),
                    reference_url: Some(ref_url),
                    details: format!("AlienVault OTX lists {pulses} URL pulse(s) for exact link."),
                }
            } else {
                not_found(IntelSourceId::AlienVaultOtx, Some(ref_url))
            }
        }
        Ok(resp) if resp.status == 404 => not_found(IntelSourceId::AlienVaultOtx, Some(ref_url)),
        Ok(resp) => error_match(
            IntelSourceId::AlienVaultOtx,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::AlienVaultOtx, Some(ref_url), e.to_string()),
    }
}

fn query_urlhaus_url(client: &WinHttpClient, keys: &IntelKeysConfig, url: &str) -> RepositoryMatch {
    let ref_url = "https://urlhaus.abuse.ch/".to_string();
    let body = format!("url={}", percent_encode(url));
    let mut headers = vec![("Content-Type", "application/x-www-form-urlencoded")];
    if let Some(ref auth) = keys.abusech_auth_key {
        headers.push(("Auth-Key", auth.as_str()));
    }

    match client.post(
        "https://urlhaus-api.abuse.ch/v1/url/",
        &headers,
        body.as_bytes(),
        MAX_LOOKUP_BYTES,
    ) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::Urlhaus, Some(ref_url), "Invalid JSON".into());
            };
            match json["query_status"].as_str() {
                Some("ok") => {
                    let threat = json["threat"].as_str().map(str::to_string);
                    let status_str = json["url_status"].as_str().unwrap_or("unknown");
                    RepositoryMatch {
                        source: IntelSourceId::Urlhaus,
                        category: IntelSourceCategory::ThreatIntelligence,
                        status: MatchStatus::Malicious,
                        confidence: 95,
                        malware_family: threat.clone(),
                        detection_ratio: Some(status_str.to_string()),
                        reference_url: json["urlhaus_reference"]
                            .as_str()
                            .map(str::to_string)
                            .or(Some(ref_url)),
                        details: format!(
                            "URLhaus confirmed malicious URL (threat: {}, status: {status_str}).",
                            threat.as_deref().unwrap_or("malware_download")
                        ),
                    }
                }
                Some("no_results") => not_found(IntelSourceId::Urlhaus, Some(ref_url)),
                Some(other) => error_match(
                    IntelSourceId::Urlhaus,
                    Some(ref_url),
                    format!("API status: {other}"),
                ),
                None => not_found(IntelSourceId::Urlhaus, Some(ref_url)),
            }
        }
        Ok(resp) if resp.status == 401 || resp.status == 403 => unconfigured(
            IntelSourceId::Urlhaus,
            Some(ref_url),
            "URLhaus API requires SHIELDOS_ABUSECH_KEY (free at auth.abuse.ch).",
        ),
        Ok(resp) => error_match(
            IntelSourceId::Urlhaus,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::Urlhaus, Some(ref_url), e.to_string()),
    }
}

fn has_otx_whitelist(json: &Value) -> bool {
    json["validation"]
        .as_array()
        .map(|arr| {
            arr.iter().any(|v| {
                let fields = [
                    v["source"].as_str(),
                    v["name"].as_str(),
                    v["message"].as_str(),
                ];
                fields.into_iter().flatten().any(|s| {
                    let low = s.to_ascii_lowercase();
                    low.contains("whitelist")
                        || low.contains("false_positive")
                        || low.contains("false positive")
                        || low.contains("nsrl")
                        || low.contains("microsoft")
                        || low.contains("known")
                        || low.contains("trusted")
                        || low.contains("majestic")
                        || low.contains("alexa")
                        || low.contains("akamai")
                })
            })
        })
        .unwrap_or(false)
}

fn query_otx_domain(client: &WinHttpClient, keys: &IntelKeysConfig, host: &str) -> RepositoryMatch {
    if host.is_empty() {
        return not_found(IntelSourceId::AlienVaultOtx, None);
    }
    let ref_url = format!("https://otx.alienvault.com/indicator/domain/{host}");
    let url = format!(
        "https://otx.alienvault.com/api/v1/indicators/domain/{}/general",
        percent_encode(host)
    );
    let mut headers = Vec::new();
    if let Some(ref k) = keys.otx_api_key {
        headers.push(("X-OTX-API-KEY", k.as_str()));
    }

    match client.get(&url, &headers, MAX_LOOKUP_BYTES) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::AlienVaultOtx, Some(ref_url), "Invalid JSON".into());
            };
            let pulses = json["pulse_info"]["count"].as_u64().unwrap_or(0);
            if has_otx_whitelist(&json) {
                RepositoryMatch {
                    source: IntelSourceId::AlienVaultOtx,
                    category: IntelSourceCategory::ThreatIntelligence,
                    status: MatchStatus::Clean,
                    confidence: 95,
                    malware_family: None,
                    detection_ratio: Some(format!("whitelisted ({pulses} pulses)")),
                    reference_url: Some(ref_url),
                    details: format!("Domain '{host}' is OTX-validated/whitelisted (popular domain)."),
                }
            } else if pulses > 0 {
                RepositoryMatch {
                    source: IntelSourceId::AlienVaultOtx,
                    category: IntelSourceCategory::ThreatIntelligence,
                    status: if pulses >= 3 {
                        MatchStatus::Malicious
                    } else {
                        MatchStatus::Suspicious
                    },
                    confidence: (70 + (pulses * 5).min(25)) as u8,
                    malware_family: None,
                    detection_ratio: Some(format!("{pulses} pulse(s)")),
                    reference_url: Some(ref_url),
                    details: format!("AlienVault OTX lists {pulses} pulse(s) for domain '{host}'."),
                }
            } else {
                RepositoryMatch {
                    source: IntelSourceId::AlienVaultOtx,
                    category: IntelSourceCategory::ThreatIntelligence,
                    status: MatchStatus::Clean,
                    confidence: 80,
                    malware_family: None,
                    detection_ratio: Some("0 pulses".into()),
                    reference_url: Some(ref_url),
                    details: format!("AlienVault OTX reports 0 threat pulses for '{host}'."),
                }
            }
        }
        Ok(resp) if resp.status == 404 => not_found(IntelSourceId::AlienVaultOtx, Some(ref_url)),
        Ok(resp) => error_match(
            IntelSourceId::AlienVaultOtx,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::AlienVaultOtx, Some(ref_url), e.to_string()),
    }
}

fn query_virustotal_url(
    client: &WinHttpClient,
    keys: &IntelKeysConfig,
    url_str: &str,
) -> RepositoryMatch {
    let url_id = base64_url_unpadded(url_str.as_bytes());
    let ref_url = format!("https://www.virustotal.com/gui/url/{url_id}");
    let Some(ref api_key) = keys.virustotal_api_key else {
        return unconfigured(
            IntelSourceId::VirusTotal,
            Some(ref_url),
            "Set SHIELDOS_VT_API_KEY for live 70+ engine URL reputation lookup.",
        );
    };

    let endpoint = format!("https://www.virustotal.com/api/v3/urls/{url_id}");
    match client.get(&endpoint, &[("x-apikey", api_key)], MAX_LOOKUP_BYTES) {
        Ok(resp) if resp.status == 404 => not_found(IntelSourceId::VirusTotal, Some(ref_url)),
        Ok(resp) if resp.status == 200 => parse_vt_response(&resp.body, ref_url),
        Ok(resp) => error_match(
            IntelSourceId::VirusTotal,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::VirusTotal, Some(ref_url), e.to_string()),
    }
}

fn percent_encode(input: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn base64_url_unpadded(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        }
    }
    out
}

fn query_virustotal(client: &WinHttpClient, keys: &IntelKeysConfig, sha256: &str) -> RepositoryMatch {
    let ref_url = format!("https://www.virustotal.com/gui/file/{sha256}");
    let Some(ref api_key) = keys.virustotal_api_key else {
        return unconfigured(
            IntelSourceId::VirusTotal,
            Some(ref_url),
            "Set SHIELDOS_VT_API_KEY for live 70+ AV engine reputation lookup.",
        );
    };

    let url = format!("https://www.virustotal.com/api/v3/files/{sha256}");
    match client.get(&url, &[("x-apikey", api_key)], MAX_LOOKUP_BYTES) {
        Ok(resp) if resp.status == 404 => RepositoryMatch {
            source: IntelSourceId::VirusTotal,
            category: IntelSourceCategory::SampleRepository,
            status: MatchStatus::NotFound,
            confidence: 85,
            malware_family: None,
            detection_ratio: None,
            reference_url: Some(ref_url),
            details: "Hash not present in VirusTotal database.".into(),
        },
        Ok(resp) if resp.status == 200 => parse_vt_response(&resp.body, ref_url),
        Ok(resp) => error_match(
            IntelSourceId::VirusTotal,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::VirusTotal, Some(ref_url), e.to_string()),
    }
}

fn parse_vt_response(body: &[u8], ref_url: String) -> RepositoryMatch {
    let Ok(json) = serde_json::from_slice::<Value>(body) else {
        return error_match(IntelSourceId::VirusTotal, Some(ref_url), "Invalid JSON".into());
    };
    let stats = &json["data"]["attributes"]["last_analysis_stats"];
    let mal = stats["malicious"].as_u64().unwrap_or(0);
    let susp = stats["suspicious"].as_u64().unwrap_or(0);
    let harmless = stats["harmless"].as_u64().unwrap_or(0);
    let undetected = stats["undetected"].as_u64().unwrap_or(0);
    let total = mal + susp + harmless + undetected;
    let family = json["data"]["attributes"]["popular_threat_classification"]
        ["suggested_threat_label"]
        .as_str()
        .map(str::to_string);

    let (status, confidence) = if mal >= 3 {
        (MatchStatus::Malicious, 98)
    } else if mal >= 1 || susp >= 2 {
        (MatchStatus::Suspicious, 75)
    } else {
        (MatchStatus::Clean, 92)
    };

    RepositoryMatch {
        source: IntelSourceId::VirusTotal,
        category: IntelSourceCategory::SampleRepository,
        status,
        confidence,
        malware_family: family,
        detection_ratio: Some(format!("{mal}/{total}")),
        reference_url: Some(ref_url),
        details: format!("VirusTotal engines: {mal} malicious, {susp} suspicious out of {total}."),
    }
}

fn query_malware_bazaar(
    client: &WinHttpClient,
    keys: &IntelKeysConfig,
    sha256: &str,
) -> RepositoryMatch {
    let ref_url = format!("https://bazaar.abuse.ch/sample/{sha256}/");
    let body = format!("query=get_info&hash={sha256}");
    let mut headers = vec![("Content-Type", "application/x-www-form-urlencoded")];
    if let Some(ref auth) = keys.abusech_auth_key {
        headers.push(("Auth-Key", auth.as_str()));
    }

    match client.post(
        "https://mb-api.abuse.ch/api/v1/",
        &headers,
        body.as_bytes(),
        MAX_LOOKUP_BYTES,
    ) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::MalwareBazaar, Some(ref_url), "Invalid JSON".into());
            };
            match json["query_status"].as_str() {
                Some("ok") => {
                    let sig = json["data"][0]["signature"].as_str().map(str::to_string);
                    RepositoryMatch {
                        source: IntelSourceId::MalwareBazaar,
                        category: IntelSourceCategory::SampleRepository,
                        status: MatchStatus::Malicious,
                        confidence: 98,
                        malware_family: sig.clone(),
                        detection_ratio: Some("confirmed".into()),
                        reference_url: Some(ref_url),
                        details: format!(
                            "MalwareBazaar matched sample (signature: {}).",
                            sig.as_deref().unwrap_or("unknown")
                        ),
                    }
                }
                Some("hash_not_found") => not_found(IntelSourceId::MalwareBazaar, Some(ref_url)),
                Some(other) => error_match(
                    IntelSourceId::MalwareBazaar,
                    Some(ref_url),
                    format!("API status: {other}"),
                ),
                None => error_match(
                    IntelSourceId::MalwareBazaar,
                    Some(ref_url),
                    "Missing query_status".into(),
                ),
            }
        }
        Ok(resp) if resp.status == 401 || resp.status == 403 => unconfigured(
            IntelSourceId::MalwareBazaar,
            Some(ref_url),
            "MalwareBazaar API requires SHIELDOS_ABUSECH_KEY (free Auth-Key).",
        ),
        Ok(resp) => error_match(
            IntelSourceId::MalwareBazaar,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::MalwareBazaar, Some(ref_url), e.to_string()),
    }
}

fn query_threatfox(
    client: &WinHttpClient,
    keys: &IntelKeysConfig,
    sha256: &str,
    extracted_iocs: &[String],
) -> RepositoryMatch {
    let ref_url = "https://threatfox.abuse.ch/".to_string();
    let term = extracted_iocs.first().map(String::as_str).unwrap_or(sha256);
    let payload = serde_json::json!({ "query": "search_ioc", "search_term": term }).to_string();
    let mut headers = vec![("Content-Type", "application/json")];
    if let Some(ref auth) = keys.abusech_auth_key {
        headers.push(("Auth-Key", auth.as_str()));
    }

    match client.post(
        "https://threatfox-api.abuse.ch/api/v1/",
        &headers,
        payload.as_bytes(),
        MAX_LOOKUP_BYTES,
    ) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::ThreatFox, Some(ref_url), "Invalid JSON".into());
            };
            match json["query_status"].as_str() {
                Some("ok") => {
                    let family = json["data"][0]["malware_printable"]
                        .as_str()
                        .map(str::to_string);
                    let conf = json["data"][0]["confidence_level"].as_u64().unwrap_or(80) as u8;
                    RepositoryMatch {
                        source: IntelSourceId::ThreatFox,
                        category: IntelSourceCategory::ThreatIntelligence,
                        status: MatchStatus::Malicious,
                        confidence: conf,
                        malware_family: family.clone(),
                        detection_ratio: None,
                        reference_url: Some(ref_url),
                        details: format!(
                            "ThreatFox IoC matched ({}).",
                            family.as_deref().unwrap_or("tracked IoC")
                        ),
                    }
                }
                Some("no_result") => not_found(IntelSourceId::ThreatFox, Some(ref_url)),
                Some(other) => error_match(
                    IntelSourceId::ThreatFox,
                    Some(ref_url),
                    format!("API status: {other}"),
                ),
                None => not_found(IntelSourceId::ThreatFox, Some(ref_url)),
            }
        }
        Ok(resp) if resp.status == 401 || resp.status == 403 => unconfigured(
            IntelSourceId::ThreatFox,
            Some(ref_url),
            "ThreatFox API requires SHIELDOS_ABUSECH_KEY (free Auth-Key).",
        ),
        Ok(resp) => error_match(
            IntelSourceId::ThreatFox,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::ThreatFox, Some(ref_url), e.to_string()),
    }
}

fn query_urlhaus(
    client: &WinHttpClient,
    keys: &IntelKeysConfig,
    sha256: &str,
    _extracted_iocs: &[String],
) -> RepositoryMatch {
    let ref_url = "https://urlhaus.abuse.ch/".to_string();
    let body = format!("sha256_hash={sha256}");
    let mut headers = vec![("Content-Type", "application/x-www-form-urlencoded")];
    if let Some(ref auth) = keys.abusech_auth_key {
        headers.push(("Auth-Key", auth.as_str()));
    }

    match client.post(
        "https://urlhaus-api.abuse.ch/v1/payload/",
        &headers,
        body.as_bytes(),
        MAX_LOOKUP_BYTES,
    ) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::Urlhaus, Some(ref_url), "Invalid JSON".into());
            };
            match json["query_status"].as_str() {
                Some("ok") => {
                    let sig = json["signature"].as_str().map(str::to_string);
                    let url_count = json["url_count"].as_u64().unwrap_or(0);
                    RepositoryMatch {
                        source: IntelSourceId::Urlhaus,
                        category: IntelSourceCategory::ThreatIntelligence,
                        status: MatchStatus::Malicious,
                        confidence: 95,
                        malware_family: sig,
                        detection_ratio: Some(format!("{url_count} URLs")),
                        reference_url: Some(ref_url),
                        details: format!("URLhaus tracks {url_count} distribution URL(s) for this payload."),
                    }
                }
                Some("no_results") => not_found(IntelSourceId::Urlhaus, Some(ref_url)),
                Some(other) => error_match(
                    IntelSourceId::Urlhaus,
                    Some(ref_url),
                    format!("API status: {other}"),
                ),
                None => not_found(IntelSourceId::Urlhaus, Some(ref_url)),
            }
        }
        Ok(resp) if resp.status == 401 || resp.status == 403 => unconfigured(
            IntelSourceId::Urlhaus,
            Some(ref_url),
            "URLhaus API requires SHIELDOS_ABUSECH_KEY (or use 'shieldos intel sync' for public feeds).",
        ),
        Ok(resp) => error_match(
            IntelSourceId::Urlhaus,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::Urlhaus, Some(ref_url), e.to_string()),
    }
}

fn query_otx(client: &WinHttpClient, keys: &IntelKeysConfig, sha256: &str) -> RepositoryMatch {
    let ref_url = format!("https://otx.alienvault.com/indicator/file/{sha256}");
    let url = format!("https://otx.alienvault.com/api/v1/indicators/file/{sha256}/general");
    let mut headers = Vec::new();
    if let Some(ref k) = keys.otx_api_key {
        headers.push(("X-OTX-API-KEY", k.as_str()));
    }

    match client.get(&url, &headers, MAX_LOOKUP_BYTES) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::AlienVaultOtx, Some(ref_url), "Invalid JSON".into());
            };
            let pulses = json["pulse_info"]["count"].as_u64().unwrap_or(0);
            if has_otx_whitelist(&json) {
                RepositoryMatch {
                    source: IntelSourceId::AlienVaultOtx,
                    category: IntelSourceCategory::ThreatIntelligence,
                    status: MatchStatus::Clean,
                    confidence: 90,
                    malware_family: None,
                    detection_ratio: Some(format!("whitelisted ({pulses} pulses)")),
                    reference_url: Some(ref_url),
                    details: "OTX-validated known-good/NSRL/whitelisted file.".into(),
                }
            } else if pulses > 0 {
                // OTX pulses are crowdsourced sandbox/incident graphs that often attach benign OS binaries;
                // report as Suspicious context unless corroborated by malware sample/AV engines.
                RepositoryMatch {
                    source: IntelSourceId::AlienVaultOtx,
                    category: IntelSourceCategory::ThreatIntelligence,
                    status: MatchStatus::Suspicious,
                    confidence: (60 + (pulses * 3).min(25)) as u8,
                    malware_family: None,
                    detection_ratio: Some(format!("{pulses} pulse(s)")),
                    reference_url: Some(ref_url),
                    details: format!("AlienVault OTX lists {pulses} threat pulse(s) for this SHA-256."),
                }
            } else {
                not_found(IntelSourceId::AlienVaultOtx, Some(ref_url))
            }
        }
        Ok(resp) if resp.status == 404 => not_found(IntelSourceId::AlienVaultOtx, Some(ref_url)),
        Ok(resp) => error_match(
            IntelSourceId::AlienVaultOtx,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::AlienVaultOtx, Some(ref_url), e.to_string()),
    }
}

fn query_hybrid_analysis(
    client: &WinHttpClient,
    keys: &IntelKeysConfig,
    sha256: &str,
) -> RepositoryMatch {
    let ref_url = format!("https://www.hybrid-analysis.com/sample/{sha256}");
    let Some(ref key) = keys.hybrid_analysis_api_key else {
        return unconfigured(
            IntelSourceId::HybridAnalysis,
            Some(ref_url),
            "Set SHIELDOS_HA_API_KEY for Hybrid Analysis CrowdStrike sandbox lookup.",
        );
    };

    let body = format!("hash={sha256}");
    match client.post(
        "https://www.hybrid-analysis.com/api/v2/search/hash",
        &[
            ("api-key", key.as_str()),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("User-Agent", "Falcon Sandbox"),
        ],
        body.as_bytes(),
        MAX_LOOKUP_BYTES,
    ) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::HybridAnalysis, Some(ref_url), "Invalid JSON".into());
            };
            if let Some(arr) = json.as_array()
                && let Some(first) = arr.first()
            {
                let verdict = first["verdict"].as_str().unwrap_or("unknown");
                let family = first["vx_family"].as_str().map(str::to_string);
                let status = match verdict {
                    "malicious" => MatchStatus::Malicious,
                    "suspicious" => MatchStatus::Suspicious,
                    "no specific threat" | "whitelisted" => MatchStatus::Clean,
                    _ => MatchStatus::NotFound,
                };
                return RepositoryMatch {
                    source: IntelSourceId::HybridAnalysis,
                    category: IntelSourceCategory::Sandbox,
                    status,
                    confidence: 90,
                    malware_family: family,
                    detection_ratio: Some(verdict.to_string()),
                    reference_url: Some(ref_url),
                    details: format!("Hybrid Analysis verdict: {verdict}"),
                };
            }
            not_found(IntelSourceId::HybridAnalysis, Some(ref_url))
        }
        Ok(resp) => error_match(
            IntelSourceId::HybridAnalysis,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::HybridAnalysis, Some(ref_url), e.to_string()),
    }
}

fn query_triage(client: &WinHttpClient, keys: &IntelKeysConfig, sha256: &str) -> RepositoryMatch {
    let ref_url = format!("https://tria.ge/s?q={sha256}");
    let Some(ref key) = keys.triage_api_key else {
        return unconfigured(
            IntelSourceId::HatchingTriage,
            Some(ref_url),
            "Set SHIELDOS_TRIAGE_API_KEY for Hatching Triage sandbox lookup.",
        );
    };

    let url = format!("https://tria.ge/api/v0/search?query=sha256:{sha256}");
    let bearer = format!("Bearer {key}");
    match client.get(&url, &[("Authorization", &bearer)], MAX_LOOKUP_BYTES) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::HatchingTriage, Some(ref_url), "Invalid JSON".into());
            };
            if let Some(arr) = json["data"].as_array()
                && !arr.is_empty()
            {
                let sample_id = arr[0]["id"].as_str().unwrap_or("");
                return RepositoryMatch {
                    source: IntelSourceId::HatchingTriage,
                    category: IntelSourceCategory::Sandbox,
                    status: MatchStatus::Suspicious,
                    confidence: 80,
                    malware_family: None,
                    detection_ratio: Some(format!("sample {sample_id}")),
                    reference_url: Some(ref_url),
                    details: format!("Hatching Triage has behavioral report {sample_id}."),
                };
            }
            not_found(IntelSourceId::HatchingTriage, Some(ref_url))
        }
        Ok(resp) => error_match(
            IntelSourceId::HatchingTriage,
            Some(ref_url),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::HatchingTriage, Some(ref_url), e.to_string()),
    }
}

fn query_anyrun(keys: &IntelKeysConfig, sha256: &str) -> RepositoryMatch {
    let ref_url = format!("https://any.run/malware-trends/?q={sha256}");
    if keys.anyrun_api_key.is_none() {
        return unconfigured(
            IntelSourceId::AnyRun,
            Some(ref_url),
            "Set SHIELDOS_ANYRUN_API_KEY to query ANY.RUN interactive sandbox reports.",
        );
    }
    static_reference_entry(
        IntelSourceId::AnyRun,
        ref_url,
        "ANY.RUN key configured; direct report link prepared.",
    )
}

fn query_joe_sandbox(keys: &IntelKeysConfig, sha256: &str) -> RepositoryMatch {
    let ref_url = format!("https://www.joesandbox.com/#search={sha256}");
    if keys.joesandbox_api_key.is_none() {
        return unconfigured(
            IntelSourceId::JoeSandbox,
            Some(ref_url),
            "Set SHIELDOS_JOE_API_KEY for Joe Sandbox multi-OS report lookup.",
        );
    }
    static_reference_entry(
        IntelSourceId::JoeSandbox,
        ref_url,
        "Joe Sandbox key configured; direct search link prepared.",
    )
}

fn query_misp(client: &WinHttpClient, keys: &IntelKeysConfig, sha256: &str) -> RepositoryMatch {
    let (Some(url_base), Some(api_key)) = (&keys.misp_url, &keys.misp_api_key) else {
        return unconfigured(
            IntelSourceId::Misp,
            None,
            "Set SHIELDOS_MISP_URL and SHIELDOS_MISP_API_KEY to query your MISP instance.",
        );
    };

    let endpoint = format!("{}/attributes/restSearch", url_base.trim_end_matches('/'));
    let payload = serde_json::json!({ "value": sha256, "type": "sha256" }).to_string();
    match client.post(
        &endpoint,
        &[
            ("Authorization", api_key.as_str()),
            ("Accept", "application/json"),
            ("Content-Type", "application/json"),
        ],
        payload.as_bytes(),
        MAX_LOOKUP_BYTES,
    ) {
        Ok(resp) if resp.status == 200 => {
            let Ok(json) = serde_json::from_slice::<Value>(&resp.body) else {
                return error_match(IntelSourceId::Misp, Some(endpoint), "Invalid JSON".into());
            };
            let count = json["response"]["Attribute"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            if count > 0 {
                RepositoryMatch {
                    source: IntelSourceId::Misp,
                    category: IntelSourceCategory::ThreatIntelligence,
                    status: MatchStatus::Malicious,
                    confidence: 95,
                    malware_family: None,
                    detection_ratio: Some(format!("{count} attr(s)")),
                    reference_url: Some(url_base.clone()),
                    details: format!("MISP returned {count} matching attribute(s)."),
                }
            } else {
                not_found(IntelSourceId::Misp, Some(url_base.clone()))
            }
        }
        Ok(resp) => error_match(
            IntelSourceId::Misp,
            Some(endpoint),
            format!("HTTP status {}", resp.status),
        ),
        Err(e) => error_match(IntelSourceId::Misp, Some(endpoint), e.to_string()),
    }
}

/// Downloads recent public Threat Intelligence feeds (CISA KEV CVEs + abuse.ch APIs when
/// `SHIELDOS_ABUSECH_KEY` is configured) into `<vault_dir>/threat_intel_synced.json`.
pub fn sync_public_feeds(
    client: &WinHttpClient,
    keys: &IntelKeysConfig,
    out_path: &Path,
) -> Result<SyncSummary> {
    let mut hashes: Vec<HashIntelRecord> = Vec::new();
    let mut iocs: Vec<IocIntelRecord> = Vec::new();
    let mut cve_indicators = Vec::new();
    let mut notes = Vec::new();

    // 1. CISA Known Exploited Vulnerabilities (unauthenticated JSON catalog)
    match client.get(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        &[],
        MAX_FEED_BYTES,
    ) {
        Ok(resp) if resp.status == 200 => {
            if let Ok(json) = serde_json::from_slice::<Value>(&resp.body)
                && let Some(vulns) = json["vulnerabilities"].as_array()
            {
                for v in vulns.iter().take(250) {
                    if let (Some(cve_id), Some(name)) =
                        (v["cveID"].as_str(), v["vulnerabilityName"].as_str())
                    {
                        cve_indicators.push(shield_engine::intel::CveIndicatorRule {
                            pattern: cve_id.to_ascii_lowercase(),
                            cve_id: cve_id.to_string(),
                            summary: name.to_string(),
                            severity: "high".into(),
                        });
                    }
                }
                notes.push(format!("CISA KEV synced ({} CVE rules).", cve_indicators.len()));
            }
        }
        Ok(resp) => notes.push(format!("CISA KEV returned HTTP {}.", resp.status)),
        Err(e) => notes.push(format!("CISA KEV sync failed: {e}")),
    }

    // 2. abuse.ch MalwareBazaar & URLhaus recent feeds (using Auth-Key when configured)
    if let Some(ref auth) = keys.abusech_auth_key {
        if let Ok(resp) = client.post(
            "https://mb-api.abuse.ch/api/v1/",
            &[
                ("Auth-Key", auth.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            b"query=get_recent&selector=100",
            MAX_FEED_BYTES,
        ) && resp.status == 200
            && let Ok(json) = serde_json::from_slice::<Value>(&resp.body)
            && let Some(arr) = json["data"].as_array()
        {
            for item in arr {
                if let Some(sha) = item["sha256_hash"].as_str() {
                    let family = item["signature"]
                        .as_str()
                        .unwrap_or("MalwareBazaar-Recent")
                        .to_string();
                    hashes.push(HashIntelRecord {
                        sha256: sha.to_ascii_lowercase(),
                        source: IntelSourceId::MalwareBazaar,
                        family,
                        confidence: 95,
                        detection_ratio: Some("recent-api".into()),
                        mitre_ttps: Vec::new(),
                        cves: Vec::new(),
                        reference_url: Some(format!("https://bazaar.abuse.ch/sample/{sha}/")),
                    });
                }
            }
            notes.push(format!("MalwareBazaar synced ({} hashes).", hashes.len()));
        }

        if let Ok(resp) = client.get(
            "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/500/",
            &[("Auth-Key", auth.as_str())],
            MAX_FEED_BYTES,
        ) && resp.status == 200
            && let Ok(json) = serde_json::from_slice::<Value>(&resp.body)
            && let Some(arr) = json["urls"].as_array()
        {
            for item in arr {
                if let Some(u) = item["url"].as_str() {
                    iocs.push(IocIntelRecord {
                        indicator: u.to_ascii_lowercase(),
                        kind: "url".into(),
                        source: IntelSourceId::Urlhaus,
                        family: item["threat"].as_str().unwrap_or("URLhaus-Recent").into(),
                        confidence: 85,
                        reference_url: Some("https://urlhaus.abuse.ch/".into()),
                    });
                }
            }
            notes.push(format!("URLhaus synced ({} URLs).", iocs.len()));
        }
    } else {
        notes.push(
            "Set SHIELDOS_ABUSECH_KEY (free at auth.abuse.ch) to sync MalwareBazaar/URLhaus feeds."
                .into(),
        );
    }

    let summary = SyncSummary {
        hashes_synced: hashes.len(),
        iocs_synced: iocs.len(),
        cves_synced: cve_indicators.len(),
        notes,
    };
    let feed = ThreatIntelFeedData {
        version: "synced-1.0".into(),
        updated_at: "live-sync".into(),
        hashes,
        iocs,
        rule_to_mitre: HashMap::new(),
        cve_indicators,
    };
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out_path, serde_json::to_vec(&feed)?)?;
    Ok(summary)
}

fn unconfigured(
    source: IntelSourceId,
    reference_url: Option<String>,
    details: &str,
) -> RepositoryMatch {
    RepositoryMatch {
        source,
        category: source.category(),
        status: MatchStatus::Unconfigured,
        confidence: 0,
        malware_family: None,
        detection_ratio: None,
        reference_url,
        details: details.to_string(),
    }
}

fn not_found(source: IntelSourceId, reference_url: Option<String>) -> RepositoryMatch {
    RepositoryMatch {
        source,
        category: source.category(),
        status: MatchStatus::NotFound,
        confidence: 75,
        malware_family: None,
        detection_ratio: None,
        reference_url,
        details: format!("No malicious entry found on {}.", source.display_name()),
    }
}

fn error_match(
    source: IntelSourceId,
    reference_url: Option<String>,
    msg: String,
) -> RepositoryMatch {
    RepositoryMatch {
        source,
        category: source.category(),
        status: MatchStatus::Error,
        confidence: 0,
        malware_family: None,
        detection_ratio: None,
        reference_url,
        details: msg,
    }
}

fn static_reference_entry(
    source: IntelSourceId,
    reference_url: String,
    details: &str,
) -> RepositoryMatch {
    RepositoryMatch {
        source,
        category: source.category(),
        status: MatchStatus::NotFound,
        confidence: 50,
        malware_family: None,
        detection_ratio: None,
        reference_url: Some(reference_url),
        details: details.to_string(),
    }
}
