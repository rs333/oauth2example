const REDIRECT_URI: &str = "http://127.0.0.1:8080/callback";
const DISCOVERY_URL: &str = "https://accounts.google.com/.well-known/openid-configuration";

use base64::Engine;
use rand::Rng;
use reqwest::blocking::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::OnceLock;
use url::Url;

static CLIENT_ID: OnceLock<String> = OnceLock::new();
fn get_client_id() -> &'static str {
    CLIENT_ID
        .get_or_init(|| std::env::var("CLIENT_ID").expect("CLIENT_ID not defined in environment."))
}

static CLIENT_SECRET: OnceLock<String> = OnceLock::new();
fn get_client_secret() -> &'static str {
    CLIENT_SECRET.get_or_init(|| {
        std::env::var("CLIENT_SECRET").expect("CLIENT_SECRET not defined in environment.")
    })
}

#[derive(Debug, Deserialize)]
struct DiscoveryDocument {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    issuer: String,
}

struct Pkce {
    verifier: String,
    challenge: String,
}

struct CallbackResult {
    code: String,
    state: String,
}
#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,

    #[serde(default)]
    refresh_token: Option<String>,

    id_token: String,

    token_type: String,

    expires_in: u64,
}
#[derive(Debug, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    alg: String,
    n: String,
    e: String,
}

#[derive(Debug, Deserialize)]
struct GoogleClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,

    #[serde(default)]
    email: Option<String>,

    #[serde(default)]
    email_verified: Option<bool>,

    #[serde(default)]
    name: Option<String>,

    nonce: String,
}
// Generate random bytes and encode them for OAuth state/nonce/verifier.
fn random_string(size: usize) -> String {
    let mut bytes = vec![0u8; size];

    rand::rng().fill_bytes(&mut bytes);

    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

// Create the PKCE verifier and SHA256 challenge.
fn create_pkce() -> Pkce {
    let verifier = random_string(48);

    let digest = Sha256::digest(verifier.as_bytes());

    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);

    Pkce {
        verifier,
        challenge,
    }
}

// Download Google's OpenID configuration.
fn fetch_google_config(client: &Client) -> Result<DiscoveryDocument, Box<dyn Error>> {
    let config = client
        .get(DISCOVERY_URL)
        .send()?
        .error_for_status()?
        .json::<DiscoveryDocument>()?;

    Ok(config)
}

// Construct the URL the user visits to login.
fn create_auth_url(config: &DiscoveryDocument, pkce: &Pkce, state: &str, nonce: &str) -> String {
    let mut url = Url::parse(&config.authorization_endpoint).unwrap();

    url.query_pairs_mut()
        .append_pair("client_id", get_client_id())
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("response_type", "code")
        .append_pair("scope", "openid email profile")
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", &pkce.challenge)
        .append_pair("code_challenge_method", "S256");

    url.to_string()
}

// Wait for Google's redirect.
fn wait_for_callback() -> Result<CallbackResult, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:8080")?;

    println!("Waiting for callback...");

    let (mut stream, _) = listener.accept()?;

    let mut reader = BufReader::new(&mut stream);

    let mut request_line = String::new();

    reader.read_line(&mut request_line)?;

    // Example:
    // GET /callback?code=abc&state=xyz HTTP/1.1

    let path = request_line
        .split_whitespace()
        .nth(1)
        .ok_or("bad HTTP request")?;

    let callback_url = Url::parse(&format!("http://localhost{}", path))?;

    let mut code = None;
    let mut state = None;

    for (key, value) in callback_url.query_pairs() {
        match key.as_ref() {
            "code" => {
                code = Some(value.to_string());
            }

            "state" => {
                state = Some(value.to_string());
            }

            _ => {}
        }
    }

    let response = "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html\r\n\
         \r\n\
         <h1>Login complete.</h1>\
         You may close this window.";

    stream.write_all(response.as_bytes())?;

    Ok(CallbackResult {
        code: code.ok_or("missing code")?,
        state: state.ok_or("missing state")?,
    })
}

fn exchange_code(
    client: &Client,
    config: &DiscoveryDocument,
    code: &str,
    verifier: &str,
) -> Result<TokenResponse, Box<dyn Error>> {
    let params = [
        ("code", code),
        ("client_id", get_client_id()),
        ("client_secret", get_client_secret()),
        ("redirect_uri", REDIRECT_URI),
        ("grant_type", "authorization_code"),
        ("code_verifier", verifier),
    ];

    let response = client
        .post(&config.token_endpoint)
        .form(&params)
        .send()?
        .error_for_status()?
        .json::<TokenResponse>()?;

    Ok(response)
}
fn fetch_jwks(client: &Client, uri: &str) -> Result<Jwks, Box<dyn Error>> {
    let jwks = client.get(uri).send()?.error_for_status()?.json::<Jwks>()?;

    Ok(jwks)
}

fn main() -> Result<(), Box<dyn Error>> {
    let http_client = Client::new();

    let config = fetch_google_config(&http_client)?;

    println!("Google issuer: {}", config.issuer);

    let pkce = create_pkce();

    let state = random_string(32);

    let nonce = random_string(32);

    let auth_url = create_auth_url(&config, &pkce, &state, &nonce);

    println!();
    println!("Open this URL in your browser:");
    println!();
    println!("{}", auth_url);
    println!();

    let callback = wait_for_callback()?;

    if callback.state != state {
        return Err("state mismatch".into());
    }

    println!();
    println!("Authorization code received.");

    let tokens = exchange_code(&http_client, &config, &callback.code, &pkce.verifier)?;

    println!();
    println!("Token exchange successful.");

    println!("Access token:");
    println!("{}", tokens.access_token);

    println!();

    println!("ID token:");
    println!("{}", tokens.id_token);

    let header = jsonwebtoken::decode_header(tokens.id_token.clone())?;
    println!("JWT kid: {:?}", header.kid);
    let kid = header.kid.ok_or("missing kid")?;

    let jwks = fetch_jwks(&http_client, &config.jwks_uri)?;
    for k in &jwks.keys {
        println!("   {}", k.kid);
    }

    let key = jwks
        .keys
        .iter()
        .find(|k| k.kid == kid)
        .ok_or("signing key not found")?;

    println!(" Matched key: {:?}", key);

    let decoding_key = jsonwebtoken::DecodingKey::from_rsa_components(&key.n, &key.e)?;

    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);

    validation.set_audience(&[get_client_id()]);

    validation.set_issuer(&[config.issuer.as_str()]);

    let token = tokens.id_token;
    let token_data = jsonwebtoken::decode::<GoogleClaims>(token, &decoding_key, &validation)?;
    println!("Final: {:?}", token_data);

    Ok(())
}
