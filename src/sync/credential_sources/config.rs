//! Owner configuration declares an explicit, bounded dependency graph.
use super::*;

/// This local configuration has no secret-bearing fields. Native stores and
/// credential files are provisioned separately from the vault directory.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretSourceConfig {
    Environment,
    Files {
        directory_path: PathBuf,
    },
    Systemd,
    Keyring {
        service: String,
    },
    Https {
        endpoint_url: String,
        bearer_token_ref: CredentialReference,
        #[serde(default)]
        certificate_path: Option<PathBuf>,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialBindingConfig {
    #[serde(default)]
    pub store_id: Option<cipherfs::core::StoreId>,
    pub location: cipherfs::core::storage::StoreLocation,
    pub credential_ref: CredentialReference,
}

impl ReferencedCredentialProvider {
    pub fn from_bindings(
        sources: Arc<SecretSourceRegistry>,
        bindings: &[CredentialBindingConfig],
    ) -> CredentialResult<Self> {
        if bindings.len() > 32 {
            return Err(CredentialError::Invalid);
        }
        let provider = Self::new(sources);
        let mut seen = Vec::new();
        for binding in bindings {
            let request = CredentialRequest::new(binding.store_id, binding.location.clone())?;
            if seen.contains(&request)
                || !provider
                    .sources
                    .sources
                    .contains_key(&binding.credential_ref.source)
            {
                return Err(CredentialError::Invalid);
            }
            seen.push(request.clone());
            provider.bind(request, binding.credential_ref.clone())?;
        }
        Ok(provider)
    }
}

impl SecretSourceRegistry {
    /// Construct only named sources. No secret lookup, implicit provider chain
    /// or interactive keyring access occurs while validating configuration.
    pub fn from_config(
        definitions: &BTreeMap<String, SecretSourceConfig>,
        vault_paths: &[PathBuf],
    ) -> SourceResult<Self> {
        if definitions.len() > 64 {
            return Err(SecretSourceError::Invalid);
        }
        if definitions.is_empty() {
            return Ok(Self::default());
        }
        for id in definitions.keys() {
            validate_graph(id, definitions, &mut Vec::new())?;
        }
        let vault_paths = vault_paths
            .iter()
            .map(|path| {
                if !path.is_absolute() {
                    return Err(SecretSourceError::Invalid);
                }
                std::fs::canonicalize(path).map_err(|_| SecretSourceError::Invalid)
            })
            .collect::<SourceResult<Vec<_>>>()?;
        let mut registry = Self::default();
        let mut visiting = Vec::new();
        for id in definitions.keys() {
            build(id, definitions, &vault_paths, &mut registry, &mut visiting)?;
        }
        Ok(registry)
    }
}

fn validate_graph(
    id: &str,
    definitions: &BTreeMap<String, SecretSourceConfig>,
    parents: &mut Vec<String>,
) -> SourceResult<()> {
    validate_source_id(id)?;
    if parents.len() >= 8 || parents.iter().any(|parent| parent == id) {
        return Err(SecretSourceError::Invalid);
    }
    parents.push(id.to_owned());
    if let SecretSourceConfig::Https {
        bearer_token_ref, ..
    } = definitions.get(id).ok_or(SecretSourceError::Invalid)?
    {
        bearer_token_ref
            .validate()
            .map_err(|_| SecretSourceError::Invalid)?;
        validate_graph(&bearer_token_ref.source, definitions, parents)?;
    }
    parents.pop();
    Ok(())
}

fn build(
    id: &str,
    definitions: &BTreeMap<String, SecretSourceConfig>,
    vault_paths: &[PathBuf],
    registry: &mut SecretSourceRegistry,
    visiting: &mut Vec<String>,
) -> SourceResult<Arc<dyn SecretSource>> {
    validate_source_id(id)?;
    if let Some(source) = registry.sources.get(id) {
        return Ok(source.clone());
    }
    if visiting.len() >= 8 || visiting.iter().any(|parent| parent == id) {
        return Err(SecretSourceError::Invalid);
    }
    visiting.push(id.to_owned());
    let definition = definitions.get(id).ok_or(SecretSourceError::Invalid)?;
    let source: Arc<dyn SecretSource> = match definition {
        SecretSourceConfig::Environment => Arc::new(EnvironmentSecretSource),
        SecretSourceConfig::Files { directory_path } => {
            let directory_path = external_directory(directory_path, vault_paths)?;
            Arc::new(ExternalFiles {
                directory_path: Some(directory_path),
                vault_paths: vault_paths.to_vec(),
            })
        }
        SecretSourceConfig::Systemd => Arc::new(ExternalFiles {
            directory_path: None,
            vault_paths: vault_paths.to_vec(),
        }),
        SecretSourceConfig::Keyring { service } => {
            Arc::new(KeyringSecretSource::new(service.clone())?)
        }
        SecretSourceConfig::Https {
            endpoint_url,
            bearer_token_ref,
            certificate_path,
        } => {
            bearer_token_ref
                .validate()
                .map_err(|_| SecretSourceError::Invalid)?;
            let bearer_source = build(
                &bearer_token_ref.source,
                definitions,
                vault_paths,
                registry,
                visiting,
            )?;
            let certificate_pem = certificate_path
                .as_ref()
                .map(|path| {
                    if !path.is_absolute() {
                        return Err(SecretSourceError::Invalid);
                    }
                    let mut bytes = Vec::new();
                    std::fs::File::open(path)
                        .map_err(|_| SecretSourceError::Unavailable)?
                        .take(1024 * 1024 + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|_| SecretSourceError::Unavailable)?;
                    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
                        return Err(SecretSourceError::Invalid);
                    }
                    Ok(bytes)
                })
                .transpose()?;
            Arc::new(HttpsSecretSource::new(
                endpoint_url,
                bearer_source,
                bearer_token_ref.name.clone(),
                certificate_pem,
            )?)
        }
    };
    visiting.pop();
    registry.insert(id.to_owned(), source.clone())?;
    Ok(source)
}

fn external_directory(path: &Path, vault_paths: &[PathBuf]) -> SourceResult<PathBuf> {
    FileSecretSource::new(path)?;
    let directory = std::fs::canonicalize(path).map_err(|_| SecretSourceError::Unavailable)?;
    if !directory.is_dir() || vault_paths.iter().any(|vault| directory.starts_with(vault)) {
        return Err(SecretSourceError::Invalid);
    }
    Ok(directory)
}

struct ExternalFiles {
    directory_path: Option<PathBuf>,
    vault_paths: Vec<PathBuf>,
}
impl SecretSource for ExternalFiles {
    fn read_secret(&self, name: &str) -> SourceResult<Zeroizing<Vec<u8>>> {
        let directory_path = match &self.directory_path {
            Some(path) => path.clone(),
            None => std::env::var_os("CREDENTIALS_DIRECTORY")
                .map(PathBuf::from)
                .ok_or(SecretSourceError::Unavailable)?,
        };
        // Recheck the actual location on every read, including directory
        // replacement or a systemd credential directory change after startup.
        let directory_path = external_directory(&directory_path, &self.vault_paths)?;
        FileSecretSource::new(directory_path)?.read_secret(name)
    }
}
