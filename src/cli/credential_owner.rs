//! Command-owned revocation without storing secrets in CLI arguments.

pub(crate) struct OwnedCredentials(cipherfs::sync::CredentialContext);
impl OwnedCredentials {
    pub(crate) fn environment_default() -> Self {
        Self(cipherfs::sync::CredentialContext::environment_default())
    }
    pub(crate) fn context(&self) -> cipherfs::sync::CredentialContext {
        self.0.clone()
    }
    pub(crate) fn close(&self) {
        self.0.close();
    }
}
impl Drop for OwnedCredentials {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[cfg(feature = "webdav")]
pub(crate) struct WebDavInput {
    pub(crate) username_secret: agent_first_data::secret::SecretString,
    pub(crate) password_secret: agent_first_data::secret::SecretString,
}
#[cfg(feature = "webdav")]
impl WebDavInput {
    pub(crate) fn credentials(
        &self,
    ) -> Result<cipherfs::sync::WebDavCredentials, cipherfs::sync::CredentialError> {
        cipherfs::sync::WebDavCredentials::from_secret_bytes(
            self.username_secret.expose_secret().as_bytes(),
            self.password_secret.expose_secret().as_bytes(),
            None,
        )
    }
}
#[cfg(feature = "webdav")]
pub(crate) fn prompt_webdav() -> Result<WebDavInput, Box<dyn std::error::Error>> {
    use std::io::{BufRead, IsTerminal, Read};
    fn read_private(
        prompt: &str,
    ) -> Result<agent_first_data::secret::SecretString, Box<dyn std::error::Error>> {
        if std::io::stdin().is_terminal() {
            let value =
                agent_first_data::secret::SecretString::new(rpassword::prompt_password(prompt)?);
            let length = value.expose_secret().len();
            if length == 0 || length > 65536 {
                return Err("Invalid bounded credential input".into());
            }
            return Ok(value);
        }
        let mut value = zeroize::Zeroizing::new(String::new());
        std::io::stdin().lock().take(65538).read_line(&mut value)?;
        if value.len() > 65537 {
            return Err("Invalid bounded credential input".into());
        }
        if value.ends_with('\n') {
            value.pop();
            if value.ends_with('\r') {
                value.pop();
            }
        }
        if value.is_empty() || value.len() > 65536 {
            return Err("Invalid bounded credential input".into());
        }
        // Move the finished buffer out; the emptied guard has nothing left to wipe.
        Ok(agent_first_data::secret::SecretString::new(std::mem::take(
            &mut *value,
        )))
    }
    let input = WebDavInput {
        username_secret: read_private("WebDAV username: ")?,
        password_secret: read_private("WebDAV password: ")?,
    };
    let _validated = input.credentials()?;
    Ok(input)
}
