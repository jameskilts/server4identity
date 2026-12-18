use axum::{
    Form, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect},
    routing::get,
};
use identity_server::{
    ApiResource, ApiScope, Client, ConsentResponse, GrantType, IdentityResource, IdentityServer,
    InteractionService, Subject, TestUser,
};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    return_url: String,
}

async fn login_page(Query(q): Query<HashMap<String, String>>) -> Html<String> {
    let return_url = q.get("returnUrl").cloned().unwrap_or_default();
    Html(format!(
        "<form method='post' action='/account/login'>\
         <input name='return_url' type='hidden' value='{return_url}' />\
         <input name='username' value='alice' />\
         <button type='submit'>Sign in</button></form>"
    ))
}

async fn login_submit(
    State(interaction): State<InteractionService>,
    Form(form): Form<LoginForm>,
) -> impl IntoResponse {
    let subject = Subject::new(form.username)
        .claim("name", "Alice Smith")
        .claim("email", "alice@example.com");
    let cookies = interaction.sign_in(subject).expect("sign_in");
    let mut headers = HeaderMap::new();
    cookies.apply(&mut headers);
    headers.insert(header::LOCATION, form.return_url.parse().unwrap());
    (StatusCode::FOUND, headers)
}

async fn consent_auto(
    State(interaction): State<InteractionService>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let return_url = q.get("returnUrl").cloned().unwrap_or_default();
    if let Ok(Some(ctx)) = interaction.get_authorization_context(&return_url).await {
        let _ = interaction
            .grant_consent(&return_url, None, ConsentResponse::allow(ctx.scopes))
            .await;
    }
    Redirect::to(&return_url)
}

#[tokio::main]
async fn main() {
    let server = IdentityServer::builder()
        .with_developer_signing_key()
        .with_identity_resources(IdentityResource::standard_all())
        .with_api_scopes([ApiScope::new("api1").display_name("My API")])
        .with_api_resources([ApiResource::new("api1", ["api1"])])
        .with_test_users([TestUser::new("alice", "password")
            .subject_id("alice-1")
            .claim("name", "Alice Smith")
            .claim("email", "alice@example.com")])
        .with_clients([
            Client::confidential("m2m", "secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["api1"]),
            Client::public("spa")
                .grant_types([GrantType::AuthorizationCode])
                .redirect_uris(["http://localhost:3000/callback"])
                .scopes(["openid", "profile", "email", "api1"])
                .allow_offline_access(true),
        ])
        .build()
        .expect("build identity server");

    let app = Router::new()
        .route("/account/login", get(login_page).post(login_submit))
        .route("/consent", get(consent_auto))
        .with_state(server.interaction())
        .merge(server.router());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:5000")
        .await
        .expect("bind");
    println!("IdentityServer listening on http://{}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.expect("serve");
}
