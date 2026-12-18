use identity_server::{
    ApiResource, ApiScope, Client, ConsentResponse, GrantType, HttpResponse, IdentityResource,
    IdentityServer, Subject, TestUser,
};

fn main() {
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

    let login_interaction = server.interaction();
    let consent_interaction = server.interaction();

    let app = server
        .app()
        .get_sync("/account/login", |req| {
            let return_url = req
                .query_params()
                .get("returnUrl")
                .cloned()
                .unwrap_or_default();
            HttpResponse::html(
                200,
                format!(
                    "<form method='post' action='/account/login'>\
                     <input name='return_url' type='hidden' value='{return_url}' />\
                     <input name='username' value='alice' />\
                     <button type='submit'>Sign in</button></form>"
                ),
            )
        })
        .post_sync("/account/login", move |req| {
            let form = req.form_params();
            let username = form.get("username").cloned().unwrap_or_else(|| "alice".into());
            let return_url = form.get("return_url").cloned().unwrap_or_default();
            let subject = Subject::new(username)
                .claim("name", "Alice Smith")
                .claim("email", "alice@example.com");
            let cookies = login_interaction.sign_in(subject).expect("sign_in");
            HttpResponse::redirect(return_url).with_cookies(&cookies)
        })
        .get("/consent", move |req| {
            let interaction = consent_interaction.clone();
            Box::pin(async move {
                let return_url = req
                    .query_params()
                    .get("returnUrl")
                    .cloned()
                    .unwrap_or_default();
                if let Ok(Some(ctx)) = interaction.get_authorization_context(&return_url).await {
                    let _ = interaction
                        .grant_consent(&return_url, None, ConsentResponse::allow(ctx.scopes))
                        .await;
                }
                HttpResponse::redirect(return_url)
            })
        });

    let listener = app.bind("127.0.0.1:5000").expect("bind");
    println!(
        "IdentityServer (framework-free) listening on http://{}",
        listener.local_addr().unwrap()
    );
    listener.serve().expect("serve");
}
