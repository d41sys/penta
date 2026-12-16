//! What a script or a page file names in braces and its test fills in at run time.

/// The token `{jwt}` stands for: the lab's HS256 token, signed here with `lab-secret` so that no
/// signed token is kept in the repository.
pub fn lab_jwt() -> String {
    penta_proxy::decoder_crypto::jwt_sign(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"user-101","role":"auditor","exp":4102444800}"#,
        "lab-secret",
    )
    .expect("HS256 signs with any secret")
}
