//! dstack's versioned attestation envelope, which NEAR's model reports carry in `dstack_attestation`,
//! read as it states itself and never verified here. An AMD SEV-SNP report inside it is parsed for
//! display (ABI 56860, report versions 2 to 5): its signature, its VCEK, its firmware against any floor
//! and its launch measurement against any reference all stay unchecked.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_BYTES: usize = 10 << 20;
const SNP_REPORT: usize = 0x4a0;
/// dstack hashes this prefix and the deployment document into an SEV-SNP guest's HOST_DATA.
const HOST_DATA_PREFIX: &[u8] = b"dstack-mr-config-v3:\0";
const TDX: u8 = 0;
const SEV_SNP: u8 = 3;
const POLICY_MIGRATE_MA: u64 = 1 << 18;
const POLICY_DEBUG: u64 = 1 << 19;

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "platform", rename_all = "kebab-case")]
pub enum Evidence {
    Tdx { quote_bytes: usize },
    SevSnp(Box<Snp>),
}

/// An SEV-SNP attestation report's fields, as the report states them.
#[derive(Clone, Debug, Serialize)]
pub struct Snp {
    pub report_version: u32,
    /// From the report's CPUID fields, version 3 and later.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<&'static str>,
    pub vmpl: u32,
    pub policy: String,
    pub debug: bool,
    pub migration_agent: bool,
    pub launch_measurement: String,
    pub host_data: String,
    /// The reported TCB, eight bytes as stored.
    pub reported_tcb: String,
    /// The reported TCB's fields, read in Turin's layout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware: Option<Turin>,
    /// Certificates the envelope carries; none means the VCEK is to be fetched from AMD's KDS.
    pub certificates: usize,
    pub runtime_events: usize,
    /// The deployment document whose hash HOST_DATA is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<Config>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Turin {
    pub fmc: u8,
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

/// dstack's deployment document for an SEV-SNP guest (version 3).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Config {
    pub version: u8,
    pub key_provider: String,
    pub compose_hash: String,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub gpu_policy_hash: Option<String>,
}

/// Reads a `dstack_attestation` value: hex of a SCALE envelope.
pub fn read(text: &str) -> Result<Evidence> {
    ensure!(
        text.len() <= MAX_BYTES * 2,
        "dstack_attestation is over {} MB",
        MAX_BYTES >> 20
    );
    let bytes = hex::decode(text.trim()).context("dstack_attestation is not hex")?;
    match bytes.as_slice() {
        [0, tag, rest @ ..] => scale(*tag, rest),
        [0x80..=0x8f | 0xde | 0xdf, ..] => {
            bail!("dstack_attestation is a MessagePack envelope, which this build does not read")
        }
        _ => bail!("dstack_attestation is not a dstack envelope"),
    }
}

/// The platform's part of the envelope, before the runtime events.
enum Platform<'a> {
    Tdx(usize),
    SevSnp {
        report: &'a [u8],
        certificates: usize,
        config: &'a [u8],
    },
}

fn scale(tag: u8, rest: &[u8]) -> Result<Evidence> {
    let mut input = Scale(rest);
    let platform = match tag {
        TDX => input.tdx()?,
        SEV_SNP => input.sev_snp()?,
        other => bail!("dstack_attestation names platform {other}, which this build does not read"),
    };
    let runtime_events = input.events()?;
    input.take(64)?;
    input.bytes()?;
    ensure!(input.0.is_empty(), "dstack_attestation has trailing bytes");
    Ok(match platform {
        Platform::Tdx(quote_bytes) => Evidence::Tdx { quote_bytes },
        Platform::SevSnp {
            report,
            certificates,
            config,
        } => Evidence::SevSnp(Box::new(snp(report, certificates, config, runtime_events)?)),
    })
}

fn snp(report: &[u8], certificates: usize, config: &[u8], runtime_events: usize) -> Result<Snp> {
    ensure!(
        report.len() == SNP_REPORT,
        "an SEV-SNP report of {} bytes, not {SNP_REPORT}",
        report.len()
    );
    let report_version = le32(report, 0);
    ensure!(
        (2..=5).contains(&report_version),
        "SEV-SNP report version {report_version}, which this build does not read"
    );
    let policy = u64::from_le_bytes(array(&report[0x08..0x10]));
    let cpu = (report_version >= 3)
        .then(|| cpu(report[0x188], report[0x189]))
        .flatten();
    let tcb = &report[0x180..0x188];
    let host_data = &report[0xc0..0xe0];
    let bound = Sha256::new()
        .chain_update(HOST_DATA_PREFIX)
        .chain_update(config)
        .finalize();
    Ok(Snp {
        report_version,
        cpu,
        vmpl: le32(report, 0x30),
        policy: format!("{policy:#x}"),
        debug: policy & POLICY_DEBUG != 0,
        migration_agent: policy & POLICY_MIGRATE_MA != 0,
        launch_measurement: hex::encode(&report[0x90..0xc0]),
        host_data: hex::encode(host_data),
        reported_tcb: hex::encode(tcb),
        firmware: (cpu == Some(TURIN)).then(|| Turin {
            fmc: tcb[0],
            bootloader: tcb[1],
            tee: tcb[2],
            snp: tcb[3],
            microcode: tcb[7],
        }),
        certificates,
        runtime_events,
        config: (bound.as_slice() == host_data)
            .then(|| serde_json::from_slice(config).ok())
            .flatten(),
    })
}

const TURIN: &str = "Turin";

/// The EPYC generation of a CPUID family and model.
fn cpu(family: u8, model: u8) -> Option<&'static str> {
    match (family, model) {
        (0x19, 0x00..=0x0f) => Some("Milan"),
        (0x19, _) => Some("Genoa"),
        (0x1a, _) => Some(TURIN),
        _ => None,
    }
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(bytes);
    out
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(array(&bytes[at..at + 4]))
}

/// SCALE's compact lengths and byte vectors, bounded by the input.
struct Scale<'a>(&'a [u8]);

impl<'a> Scale<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.0.len() >= n, "dstack_attestation ends early");
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn count(&mut self) -> Result<usize> {
        let first = self.take(1)?[0];
        let value = match first & 3 {
            0 => u64::from(first >> 2),
            1 => u64::from(u16::from_le_bytes([first, self.take(1)?[0]]) >> 2),
            2 => {
                let b = self.take(3)?;
                u64::from(u32::from_le_bytes([first, b[0], b[1], b[2]]) >> 2)
            }
            _ => {
                let n = usize::from(first >> 2) + 4;
                ensure!(n <= 8, "dstack_attestation holds a length over 64 bits");
                let mut le = [0; 8];
                le[..n].copy_from_slice(self.take(n)?);
                u64::from_le_bytes(le)
            }
        };
        let value = usize::try_from(value)?;
        ensure!(value <= self.0.len(), "dstack_attestation ends early");
        Ok(value)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.count()?;
        self.take(n)
    }

    /// A TDX quote and its platform event log (register, type, digest, name, payload).
    fn tdx(&mut self) -> Result<Platform<'a>> {
        let quote = self.bytes()?;
        for _ in 0..self.count()? {
            self.take(8)?;
            self.bytes()?;
            self.bytes()?;
            self.bytes()?;
        }
        Ok(Platform::Tdx(quote.len()))
    }

    /// An SEV-SNP report, its certificates and the deployment document.
    fn sev_snp(&mut self) -> Result<Platform<'a>> {
        let report = self.bytes()?;
        let certificates = self.count()?;
        for _ in 0..certificates {
            self.bytes()?;
        }
        let config = self.bytes()?;
        Ok(Platform::SevSnp {
            report,
            certificates,
            config,
        })
    }

    /// dstack's runtime events, each a name and a payload.
    fn events(&mut self) -> Result<usize> {
        let n = self.count()?;
        for _ in 0..n {
            self.bytes()?;
            self.bytes()?;
        }
        Ok(n)
    }
}

impl Evidence {
    /// The platform and its first measurement, for one line.
    pub fn label(&self) -> String {
        match self {
            Self::Tdx { .. } => "Intel TDX in dstack's envelope".to_owned(),
            Self::SevSnp(s) => format!(
                "AMD SEV-SNP, launch measurement {}…",
                &s.launch_measurement[..16]
            ),
        }
    }

    /// What the envelope states of itself, unverified.
    pub fn describe(&self) -> String {
        let Self::SevSnp(s) = self else {
            return format!("{}, as it states", self.label());
        };
        let cpu = s
            .cpu
            .map_or_else(String::new, |c| format!(" from a {c} CPU"));
        let firmware = s.firmware.map_or_else(String::new, |f| {
            format!(", SNP firmware {} and microcode {}", f.snp, f.microcode)
        });
        let debug = match (s.debug, s.migration_agent) {
            (false, false) => "",
            (true, _) => ", debug allowed",
            (false, true) => ", a migration agent allowed",
        };
        let bound = s.config.as_ref().map_or_else(
            || "HOST_DATA binds no dstack deployment document".to_owned(),
            |c| {
                format!(
                    "compose {} bound by HOST_DATA",
                    &c.compose_hash[..c.compose_hash.len().min(8)]
                )
            },
        );
        format!(
            "AMD SEV-SNP report v{}{cpu}, launch measurement {}…{firmware}{debug}, {bound}, as the report states: its signature unchecked",
            s.report_version,
            &s.launch_measurement[..16]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENVELOPE: &str = include_str!("../tests/fixtures/snp/envelope.hex");

    fn compact(n: usize) -> Vec<u8> {
        match n {
            0..=0x3f => vec![(n as u8) << 2],
            0x40..=0x3fff => ((n as u16) << 2 | 1).to_le_bytes().to_vec(),
            _ => ((n as u32) << 2 | 2).to_le_bytes().to_vec(),
        }
    }

    fn vector(bytes: &[u8]) -> Vec<u8> {
        [compact(bytes.len()), bytes.to_vec()].concat()
    }

    fn snp_envelope(report: &[u8], config: &[u8]) -> String {
        let parts = [
            vec![0, SEV_SNP],
            vector(report),
            compact(0),
            vector(config),
            compact(0),
            vec![0; 64],
            vector(b"{}"),
        ];
        hex::encode(parts.concat())
    }

    fn report() -> Vec<u8> {
        hex::decode(ENVELOPE.trim()).unwrap()[4..4 + SNP_REPORT].to_vec()
    }

    #[test]
    fn reads_nears_sev_snp_envelope_as_it_states_itself() {
        let Evidence::SevSnp(s) = read(ENVELOPE).unwrap() else {
            panic!("not SEV-SNP");
        };
        assert_eq!((s.report_version, s.cpu, s.vmpl), (5, Some(TURIN), 0));
        assert_eq!(
            (s.policy.as_str(), s.debug, s.migration_agent),
            ("0x30000", false, false)
        );
        assert!(s.launch_measurement.starts_with("88eb78db63abd0a1"));
        assert_eq!(
            s.firmware,
            Some(Turin {
                fmc: 1,
                bootloader: 3,
                tee: 3,
                snp: 8,
                microcode: 118
            })
        );
        assert_eq!((s.certificates, s.runtime_events), (0, 0));
        let config = s.config.as_ref().unwrap();
        assert_eq!((config.version, config.key_provider.as_str()), (3, "kms"));
        assert!(config.compose_hash.starts_with("d9dd0f47"));
        assert!(
            config
                .instance_id
                .as_deref()
                .unwrap()
                .starts_with("13cd2e59")
        );
        assert!(config.gpu_policy_hash.is_some());
        let line = Evidence::SevSnp(s).describe();
        assert!(
            line.starts_with(
                "AMD SEV-SNP report v5 from a Turin CPU, launch measurement 88eb78db63abd0a1…"
            ),
            "{line}"
        );
        assert!(
            line.contains("SNP firmware 8 and microcode 118, compose d9dd0f47 bound by HOST_DATA"),
            "{line}"
        );
        assert!(line.ends_with("its signature unchecked"), "{line}");
    }

    #[test]
    fn a_config_host_data_does_not_hash_to_is_not_read() {
        let envelope = snp_envelope(
            &report(),
            br#"{"version":3,"key_provider":"kms","compose_hash":"00"}"#,
        );
        let Evidence::SevSnp(s) = read(&envelope).unwrap() else {
            panic!("not SEV-SNP");
        };
        assert!(s.config.is_none());
        assert!(
            Evidence::SevSnp(s)
                .describe()
                .contains("HOST_DATA binds no dstack deployment document")
        );
    }

    #[test]
    fn a_debug_policy_is_named() {
        let mut report = report();
        report[0x0a] |= 0x08;
        let Evidence::SevSnp(s) = read(&snp_envelope(&report, b"{}")).unwrap() else {
            panic!("not SEV-SNP");
        };
        assert!(s.debug);
        assert!(Evidence::SevSnp(s).describe().contains(", debug allowed"));
    }

    #[test]
    fn a_tdx_envelope_gives_its_quote_size() {
        let parts = [
            vec![0, TDX],
            vector(&[7; 100]),
            compact(1),
            vec![0; 8],
            vector(&[1; 48]),
            vector(b"e"),
            vector(b"p"),
            compact(0),
            vec![0; 64],
            vector(b""),
        ];
        let evidence = read(&hex::encode(parts.concat())).unwrap();
        assert!(matches!(evidence, Evidence::Tdx { quote_bytes: 100 }));
        assert_eq!(evidence.label(), "Intel TDX in dstack's envelope");
    }

    #[test]
    fn a_truncated_trailing_or_foreign_envelope_is_refused() {
        let whole = ENVELOPE.trim();
        let refusal = |text: &str| read(text).map(|_| ()).unwrap_err().to_string();
        assert!(refusal(&whole[..whole.len() - 2]).contains("ends early"));
        assert!(refusal(&format!("{whole}00")).contains("trailing bytes"));
        assert!(refusal("8100").contains("MessagePack"));
        assert!(refusal("0009").contains("platform 9"));
        assert!(refusal("0a1b").contains("not a dstack envelope"));
        assert!(refusal("zz").contains("not hex"));
        let mut short = report();
        short.truncate(100);
        assert!(refusal(&snp_envelope(&short, b"{}")).contains("100 bytes"));
    }
}
