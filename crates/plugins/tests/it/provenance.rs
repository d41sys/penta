//! The provenance gate at both publication points: a plugin folder moved into `plugins/<id>`
//! and a downloaded artifact unpacked into its folder.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use plugins::installer::{self, InstallError};
use plugins::provenance::{Content, SIGNATURE_FILE, sign_bundle};
use plugins::{
    EphemeralPluginDir, ExpectedArtifact, PluginManifest, PluginSignature, ProvenanceCheck,
    ProvenanceError, TrustRoots, TrustedKey, Unsigned, install_artifact_bytes, sha256_hex,
};
use policy::SigningKeyPair;

type TestResult = Result<(), Box<dyn Error>>;

const MANIFEST: &str = "apiVersion: penta/v1
id: signed-guide
name: Signed guide
version: 1.0.0
summary: A guide
license: MIT
risk: passive
guide: GUIDE.md
runtime:
  tier: 3
  network: none
  host:
    command: [\"true\"]
actions:
  - name: run
    description: Run.
    risk: passive
    args_template: []
";

struct Fixture {
    root: EphemeralPluginDir,
    key: SigningKeyPair,
    trust: TrustRoots,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        let root = EphemeralPluginDir::create(&std::env::temp_dir(), "gate-test")?;
        fs::create_dir(root.path().join("ws"))?;
        fs::create_dir(root.path().join("bundle"))?;
        fs::write(root.path().join("bundle/plugin.yaml"), MANIFEST)?;
        fs::write(root.path().join("bundle/GUIDE.md"), "# Guide\n")?;
        let key = SigningKeyPair::generate();
        let trust = TrustRoots {
            keys: vec![TrustedKey {
                id: "test-key".to_string(),
                public_key: key.public_key_hex(),
            }],
            ..TrustRoots::default()
        };
        Ok(Self { root, key, trust })
    }

    fn ws(&self) -> PathBuf {
        self.root.path().join("ws")
    }

    fn bundle(&self) -> PathBuf {
        self.root.path().join("bundle")
    }

    fn manifest(&self) -> Result<PluginManifest, Box<dyn Error>> {
        Ok(PluginManifest::load_from_dir(self.bundle())?.0)
    }

    fn sign(&self) -> TestResult {
        sign_bundle(&self.bundle(), &self.manifest()?, "test-key", &self.key)?;
        Ok(())
    }

    /// Stage the bundle, let `tamper` at the staged files, then publish.
    fn install(
        &self,
        trust: &TrustRoots,
        unsigned: Unsigned,
        tamper: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<Result<PathBuf, InstallError>, Box<dyn Error>> {
        let incoming = installer::stage_install(&self.ws())?;
        let manifest = installer::stage_bundle_files(&incoming, &self.bundle())?;
        tamper(&incoming.dir)?;
        Ok(installer::finalize_install(
            &self.ws(),
            &incoming,
            &manifest,
            false,
            ProvenanceCheck { trust, unsigned },
        ))
    }

    fn published_nothing(&self) -> TestResult {
        let left: Vec<_> = fs::read_dir(self.ws().join("plugins"))?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<Result<_, _>>()?;
        assert!(left.is_empty(), "{left:?}");
        Ok(())
    }
}

fn refused<T: std::fmt::Debug>(result: Result<T, InstallError>) -> ProvenanceError {
    match result {
        Err(InstallError::Provenance(e)) => e,
        other => panic!("expected a provenance refusal, got {other:?}"),
    }
}

#[test]
fn a_signed_bundle_is_published_with_the_signed_manifest() -> TestResult {
    let f = Fixture::new()?;
    f.sign()?;
    let dir = f.install(&f.trust, Unsigned::Refuse, |_| Ok(()))??;
    assert_eq!(fs::read_to_string(dir.join("plugin.yaml"))?, MANIFEST);
    assert!(dir.join(SIGNATURE_FILE).is_file());
    Ok(())
}

/// A tool's config ships with the plugin, is published and is covered by the signature.
#[test]
fn files_a_manifest_lists_are_signed_and_published() -> TestResult {
    let f = Fixture::new()?;
    let config = f.bundle().join("tool.yaml");
    fs::write(
        f.bundle().join("plugin.yaml"),
        format!("{MANIFEST}files: [tool.yaml]\n"),
    )?;
    let incoming = installer::stage_install(&f.ws())?;
    assert!(installer::stage_bundle_files(&incoming, &f.bundle()).is_err());
    installer::discard_incoming(&f.ws(), &incoming);

    std::os::unix::fs::symlink("/etc/hosts", &config)?;
    let incoming = installer::stage_install(&f.ws())?;
    assert!(installer::stage_bundle_files(&incoming, &f.bundle()).is_err());
    installer::discard_incoming(&f.ws(), &incoming);

    fs::remove_file(&config)?;
    fs::write(&config, "a: 1\n")?;
    f.sign()?;
    let result = f.install(&f.trust, Unsigned::Allow, |dir| {
        fs::write(dir.join("tool.yaml"), "a: 2\n")
    })?;
    assert!(matches!(
        refused(result),
        ProvenanceError::DigestMismatch { .. }
    ));
    f.published_nothing()?;
    let dir = f.install(&f.trust, Unsigned::Refuse, |_| Ok(()))??;
    assert_eq!(fs::read_to_string(dir.join("tool.yaml"))?, "a: 1\n");

    for bad in [
        "../x",
        "/etc/hosts",
        "Plugin.yaml",
        "guide.md",
        "src/x",
        "program/x",
        ".penta-run",
    ] {
        let mut manifest = f.manifest()?;
        manifest.files = vec![bad.to_string()];
        assert!(manifest.validate().is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn finalize_install_refuses_an_unsigned_bundle_unless_allowed() -> TestResult {
    let f = Fixture::new()?;
    let result = f.install(&f.trust, Unsigned::Refuse, |_| Ok(()))?;
    assert!(matches!(refused(result), ProvenanceError::Unsigned));
    f.published_nothing()?;
    assert!(
        f.install(&f.trust, Unsigned::Allow, |_| Ok(()))??
            .join("GUIDE.md")
            .is_file()
    );
    Ok(())
}

/// A signed install keeps its own `plugin.yaml`, so the one shown to the operator must match.
#[test]
fn finalize_install_refuses_a_manifest_other_than_the_signed_one() -> TestResult {
    let f = Fixture::new()?;
    f.sign()?;
    let incoming = installer::stage_install(&f.ws())?;
    let mut shown = installer::stage_bundle_files(&incoming, &f.bundle())?;
    shown.summary = "Something else".to_string();
    let result = installer::finalize_install(
        &f.ws(),
        &incoming,
        &shown,
        false,
        ProvenanceCheck {
            trust: &f.trust,
            unsigned: Unsigned::Allow,
        },
    );
    assert!(matches!(
        refused(result),
        ProvenanceError::DigestMismatch { .. }
    ));
    f.published_nothing()
}

#[test]
fn revoked_content_is_refused_in_any_letter_case() -> TestResult {
    let f = Fixture::new()?;
    let signature = sign_bundle(&f.bundle(), &f.manifest()?, "test-key", &f.key)?;
    let mut trust = f.trust.clone();
    trust
        .revoked_digests
        .insert(signature.sha256.to_ascii_uppercase());
    let result = f.install(&trust, Unsigned::Allow, |_| Ok(()))?;
    assert!(matches!(
        refused(result),
        ProvenanceError::RevokedContent(_)
    ));
    f.published_nothing()
}

#[cfg(unix)]
#[test]
fn signing_replaces_a_signature_link_instead_of_writing_through_it() -> TestResult {
    let f = Fixture::new()?;
    let outside = f.root.path().join("outside");
    fs::write(&outside, "keep me")?;
    std::os::unix::fs::symlink(&outside, f.bundle().join(SIGNATURE_FILE))?;
    f.sign()?;
    assert_eq!(fs::read_to_string(&outside)?, "keep me");
    assert!(
        fs::symlink_metadata(f.bundle().join(SIGNATURE_FILE))?
            .file_type()
            .is_file()
    );
    Ok(())
}

/// Allowing unsigned content never allows a signature that is wrong.
#[test]
fn finalize_install_refuses_tampered_added_unknown_and_revoked_content() -> TestResult {
    let f = Fixture::new()?;
    f.sign()?;
    let tampered = f.install(&f.trust, Unsigned::Allow, |staged| {
        fs::write(staged.join("GUIDE.md"), "# Guide\nrun this\n")
    })?;
    assert!(matches!(
        refused(tampered),
        ProvenanceError::DigestMismatch { .. }
    ));
    let added = f.install(&f.trust, Unsigned::Allow, |staged| {
        fs::write(staged.join("extra.sh"), "echo\n")
    })?;
    assert!(matches!(
        refused(added),
        ProvenanceError::DigestMismatch { .. }
    ));
    let unknown = f.install(&TrustRoots::default(), Unsigned::Allow, |_| Ok(()))?;
    assert!(matches!(refused(unknown), ProvenanceError::UnknownKey(_)));
    let mut revoked = f.trust.clone();
    revoked.revoked_keys.insert("test-key".to_string());
    let result = f.install(&revoked, Unsigned::Allow, |_| Ok(()))?;
    assert!(matches!(refused(result), ProvenanceError::RevokedKey(_)));
    let forged = f.install(&f.trust, Unsigned::Allow, |staged| {
        let path = staged.join(SIGNATURE_FILE);
        let mut sig: PluginSignature = serde_json::from_slice(&fs::read(&path)?)?;
        sig.signature = SigningKeyPair::generate().sign_hex(b"other");
        fs::write(path, serde_json::to_vec(&sig)?)
    })?;
    assert!(matches!(refused(forged), ProvenanceError::BadSignature));
    f.published_nothing()
}

/// The other publication point: nothing is unpacked into the folder when the gate refuses.
#[test]
fn artifact_install_refuses_unsigned_and_wrongly_signed_bytes() -> TestResult {
    let f = Fixture::new()?;
    let bytes = b"#!/bin/sh\necho ok\n";
    let sha = sha256_hex(bytes);
    let good = PluginSignature::sign(Content::Artifact, &sha, "test-key", &f.key);
    // A signature over other bytes, relabelled with this digest.
    let mut wrong = PluginSignature::sign(Content::Artifact, &sha256_hex(b"x"), "test-key", &f.key);
    wrong.sha256.clone_from(&sha);
    // A bundle signature must not pass for an artifact's.
    let other_kind = PluginSignature::sign(Content::Bundle, &sha, "test-key", &f.key);
    let dest = f.root.path().join("dl");
    let install = |signature: Option<&PluginSignature>, unsigned| {
        let expected = ExpectedArtifact {
            sha256: &sha,
            signature,
            check: ProvenanceCheck {
                trust: &f.trust,
                unsigned,
            },
        };
        install_artifact_bytes("tool", bytes, expected, &dest, "tool")
    };
    assert!(matches!(
        refused(install(None, Unsigned::Refuse)),
        ProvenanceError::Unsigned
    ));
    for signature in [&wrong, &other_kind] {
        assert!(matches!(
            refused(install(Some(signature), Unsigned::Allow)),
            ProvenanceError::BadSignature
        ));
    }
    assert!(!dest.exists());
    assert!(
        install(Some(&good), Unsigned::Refuse)?
            .entrypoint_path
            .is_file()
    );
    Ok(())
}
