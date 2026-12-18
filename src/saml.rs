use crate::{
    crypto::{Jwk, SigningAlgorithm, random_hex, sha256_bytes_b64},
    error::{Error, ProtocolError},
    interaction::extract_session_id_from_headers,
    server::ServerState,
    stores::select_signing_key,
    util::{
        append_query_param, b64_decode, b64_encode, html_escape, now_unix, parse_form_urlencoded,
    },
};
use axum::{
    extract::{RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use std::{str::FromStr, sync::Arc};

/// Returns SAML 2.0 IdP metadata XML (`GET /saml/metadata`).
pub(crate) async fn metadata(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<Response, ProtocolError> {
    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);
    let sso_url = format!("{base_url}/saml/sso");
    let keys = state
        .signing_keys
        .get_signing_keys()
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    let key_info = keys
        .first()
        .map(|k| format!("<!-- Signing kid={} alg={} -->", html_escape(k.kid()), k.alg()))
        .unwrap_or_default();

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity}">
  {key_info}
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{sso}"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{sso}"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
        entity = html_escape(&issuer),
        sso = html_escape(&sso_url),
    );

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
    );
    Ok((StatusCode::OK, resp_headers, xml).into_response())
}

pub(crate) async fn sso_get(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let q = parse_form_urlencoded(raw_query.as_deref().unwrap_or(""));
    process_sso(state, headers, q).await
}

pub(crate) async fn sso_post(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form = parse_form_urlencoded(&body);
    process_sso(state, headers, form).await
}

async fn process_sso(
    state: Arc<ServerState>,
    headers: HeaderMap,
    params: std::collections::HashMap<String, String>,
) -> Response {
    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);

    let sp_entity_id = params
        .get("sp_entity_id")
        .or_else(|| params.get("Issuer"))
        .map(String::as_str)
        .unwrap_or("");

    let Some(sp) = state
        .saml_service_providers
        .iter()
        .find(|s| s.entity_id == sp_entity_id)
        .cloned()
    else {
        return ProtocolError::unauthorized_client("unknown SAML Service Provider").into_response();
    };

    let now = now_unix();
    let Some(session) = extract_session_id_from_headers(&headers, &state.options.session_cookie_name)
        .and_then(|sid| state.sessions.get(&sid, now))
    else {
        let mut return_url = format!("{base_url}/saml/sso?sp_entity_id={}", crate::util::url_encode(&sp.entity_id));
        if let Some(rs) = params.get("RelayState") {
            return_url = append_query_param(&return_url, "RelayState", rs);
        }
        let login_url = append_query_param(
            &state.options.user_interaction.login_url,
            &state.options.user_interaction.login_return_url_parameter,
            &return_url,
        );
        return Redirect::to(&login_url).into_response();
    };

    let key = match select_signing_key(state.signing_keys.as_ref(), &[]).await {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };

    let assertion_id = format!("_id{}", random_hex(16));
    let response_id = format!("_resp{}", random_hex(16));
    let exp = now + sp.assertion_lifetime_seconds;

    let mut attrs_xml = String::new();
    for (k, v) in &session.subject.claims {
        let val_str = v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string());
        attrs_xml.push_str(&format!(
            r#"<saml:Attribute Name="{name}"><saml:AttributeValue>{val}</saml:AttributeValue></saml:Attribute>"#,
            name = html_escape(k),
            val = html_escape(&val_str),
        ));
    }

    let unsigned_assertion = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" IssueInstant="{now}" Version="2.0"><saml:Issuer>{iss}</saml:Issuer><saml:Subject><saml:NameID Format="{nif}">{sub}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{exp}" Recipient="{acs}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{now}" NotOnOrAfter="{exp}"><saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{auth_time}" SessionIndex="{sid}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{attrs}</saml:AttributeStatement></saml:Assertion>"#,
        id = html_escape(&assertion_id),
        iss = html_escape(&issuer),
        nif = html_escape(&sp.name_id_format),
        sub = html_escape(&session.subject.subject_id),
        acs = html_escape(&sp.assertion_consumer_service_url),
        aud = html_escape(&sp.entity_id),
        auth_time = session.subject.auth_time,
        sid = html_escape(&session.session_id),
        attrs = attrs_xml,
    );

    let digest_val = sha256_bytes_b64(unsigned_assertion.as_bytes());
    let signed_info = format!(
        r##"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{alg}"/><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##,
        alg = key.alg().as_str(),
        id = html_escape(&assertion_id),
        digest = html_escape(&digest_val),
    );
    let sig_bytes = match key.sign_raw(signed_info.as_bytes()) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let sig_b64 = b64_encode(&sig_bytes);
    let signature_xml = format!(
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"#
    );

    let signed_assertion = unsigned_assertion.replacen(
        "</saml:Assertion>",
        &format!("{signature_xml}</saml:Assertion>"),
        1,
    );

    let saml_response_xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="{resp_id}" Version="2.0" IssueInstant="{now}" Destination="{acs}"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{iss}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{signed_assertion}</samlp:Response>"#,
        resp_id = html_escape(&response_id),
        acs = html_escape(&sp.assertion_consumer_service_url),
        iss = html_escape(&issuer),
    );

    let encoded_resp = b64_encode(saml_response_xml.as_bytes());
    let relay_input = params
        .get("RelayState")
        .map(|rs| {
            format!(
                "<input type='hidden' name='RelayState' value='{}' />",
                html_escape(rs)
            )
        })
        .unwrap_or_default();

    let html = format!(
        "<!DOCTYPE html><html><body>\
         <form method='post' action='{acs}'>\
         <input type='hidden' name='SAMLResponse' value='{resp}' />\
         {relay_input}<noscript><button>Continue</button></noscript></form>\
         <script>window.addEventListener('load', function(){{document.forms[0].submit();}});</script>\
         </body></html>",
        acs = html_escape(&sp.assertion_consumer_service_url),
        resp = html_escape(&encoded_resp),
    );

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, no-cache"));
    (resp_headers, Html(html)).into_response()
}

/// Cryptographically verifies a Base64-encoded SAML 2.0 Response's enveloped `<ds:Signature>`
/// and assertion digest, returning the verified assertion XML and `<saml:NameID>` subject.
pub fn verify_saml_response(saml_response_b64: &str, jwk: &Jwk) -> Result<(String, String), Error> {
    let xml_bytes = b64_decode(saml_response_b64)?;
    let xml = String::from_utf8(xml_bytes)
        .map_err(|e| Error::Crypto(format!("invalid SAML XML UTF-8: {e}")))?;

    let sig_start = xml
        .find("<ds:Signature ")
        .ok_or_else(|| Error::Crypto("SAML response missing <ds:Signature>".into()))?;
    let sig_end = xml[sig_start..]
        .find("</ds:Signature>")
        .map(|i| sig_start + i + "</ds:Signature>".len())
        .ok_or_else(|| Error::Crypto("unterminated <ds:Signature>".into()))?;
    let sig_block = &xml[sig_start..sig_end];

    let assertion_start = xml
        .find("<saml:Assertion ")
        .ok_or_else(|| Error::Crypto("SAML response missing <saml:Assertion>".into()))?;
    let assertion_end = xml[assertion_start..]
        .find("</saml:Assertion>")
        .map(|i| assertion_start + i + "</saml:Assertion>".len())
        .ok_or_else(|| Error::Crypto("unterminated <saml:Assertion>".into()))?;

    let unsigned_assertion = format!(
        "{}{}",
        &xml[assertion_start..sig_start],
        &xml[sig_end..assertion_end]
    );

    let digest_val = extract_xml_tag_text(sig_block, "ds:DigestValue")?;
    let computed_digest = sha256_bytes_b64(unsigned_assertion.as_bytes());
    if digest_val != computed_digest {
        return Err(Error::Crypto("SAML assertion digest mismatch".into()));
    }

    let signed_info_start = sig_block
        .find("<ds:SignedInfo ")
        .ok_or_else(|| Error::Crypto("missing <ds:SignedInfo>".into()))?;
    let signed_info_end = sig_block[signed_info_start..]
        .find("</ds:SignedInfo>")
        .map(|i| signed_info_start + i + "</ds:SignedInfo>".len())
        .ok_or_else(|| Error::Crypto("unterminated <ds:SignedInfo>".into()))?;
    let signed_info = &sig_block[signed_info_start..signed_info_end];

    let alg_attr_start = signed_info
        .find("SignatureMethod Algorithm=\"")
        .map(|i| i + "SignatureMethod Algorithm=\"".len())
        .ok_or_else(|| Error::Crypto("missing SignatureMethod Algorithm".into()))?;
    let alg_attr_end = signed_info[alg_attr_start..]
        .find('"')
        .map(|i| alg_attr_start + i)
        .ok_or_else(|| Error::Crypto("malformed SignatureMethod Algorithm".into()))?;
    let alg = SigningAlgorithm::from_str(&signed_info[alg_attr_start..alg_attr_end])?;

    let sig_b64 = extract_xml_tag_text(sig_block, "ds:SignatureValue")?;
    let sig_bytes = b64_decode(&sig_b64)?;
    jwk.verify_raw(alg, signed_info.as_bytes(), &sig_bytes)?;

    let name_id = extract_xml_tag_text(&unsigned_assertion, "saml:NameID")?;
    Ok((name_id, unsigned_assertion))
}

fn extract_xml_tag_text(xml: &str, tag: &str) -> Result<String, Error> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = xml
        .find(&open)
        .ok_or_else(|| Error::Crypto(format!("missing XML tag <{tag}>")))?;
    let gt = xml[start..]
        .find('>')
        .map(|i| start + i + 1)
        .ok_or_else(|| Error::Crypto(format!("malformed XML tag <{tag}>")))?;
    let end = xml[gt..]
        .find(&close)
        .map(|i| gt + i)
        .ok_or_else(|| Error::Crypto(format!("missing closing tag </{tag}>")))?;
    Ok(xml[gt..end].to_owned())
}
