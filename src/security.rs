#![forbid(unsafe_code)]
//! Linux security properties have separate namespace and mechanism checks.
use crate::change::Change;
use crate::{
    Result,
    bytes::RawBytes,
    entry::Kind,
    fields::Fields,
    report::Unsupported,
    wire::{self, empty, present},
};
#[cfg(target_os = "linux")]
use crate::{inspection::Notice, native::get_attribute};
use linux_raw_sys::general as abi;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fs::File;
#[cfg(target_os = "linux")]
use std::{os::unix::fs::MetadataExt, sync::OnceLock};
const CAPS: &wire::Names = &[
    ("audit_control", 1 << abi::CAP_AUDIT_CONTROL),
    ("audit_read", 1 << abi::CAP_AUDIT_READ),
    ("audit_write", 1 << abi::CAP_AUDIT_WRITE),
    ("block_suspend", 1 << abi::CAP_BLOCK_SUSPEND),
    ("bpf", 1 << abi::CAP_BPF),
    ("checkpoint_restore", 1 << abi::CAP_CHECKPOINT_RESTORE),
    ("chown", 1 << abi::CAP_CHOWN),
    ("dac_override", 1 << abi::CAP_DAC_OVERRIDE),
    ("dac_read_search", 1 << abi::CAP_DAC_READ_SEARCH),
    ("fowner", 1 << abi::CAP_FOWNER),
    ("fsetid", 1 << abi::CAP_FSETID),
    ("ipc_lock", 1 << abi::CAP_IPC_LOCK),
    ("ipc_owner", 1 << abi::CAP_IPC_OWNER),
    ("kill", 1 << abi::CAP_KILL),
    ("lease", 1 << abi::CAP_LEASE),
    ("linux_immutable", 1 << abi::CAP_LINUX_IMMUTABLE),
    ("mac_admin", 1 << abi::CAP_MAC_ADMIN),
    ("mac_override", 1 << abi::CAP_MAC_OVERRIDE),
    ("mknod", 1 << abi::CAP_MKNOD),
    ("net_admin", 1 << abi::CAP_NET_ADMIN),
    ("net_bind_service", 1 << abi::CAP_NET_BIND_SERVICE),
    ("net_broadcast", 1 << abi::CAP_NET_BROADCAST),
    ("net_raw", 1 << abi::CAP_NET_RAW),
    ("perfmon", 1 << abi::CAP_PERFMON),
    ("setfcap", 1 << abi::CAP_SETFCAP),
    ("setgid", 1 << abi::CAP_SETGID),
    ("setpcap", 1 << abi::CAP_SETPCAP),
    ("setuid", 1 << abi::CAP_SETUID),
    ("sys_admin", 1 << abi::CAP_SYS_ADMIN),
    ("sys_boot", 1 << abi::CAP_SYS_BOOT),
    ("sys_chroot", 1 << abi::CAP_SYS_CHROOT),
    ("sys_module", 1 << abi::CAP_SYS_MODULE),
    ("sys_nice", 1 << abi::CAP_SYS_NICE),
    ("sys_pacct", 1 << abi::CAP_SYS_PACCT),
    ("sys_ptrace", 1 << abi::CAP_SYS_PTRACE),
    ("sys_rawio", 1 << abi::CAP_SYS_RAWIO),
    ("sys_resource", 1 << abi::CAP_SYS_RESOURCE),
    ("sys_time", 1 << abi::CAP_SYS_TIME),
    ("sys_tty_config", 1 << abi::CAP_SYS_TTY_CONFIG),
    ("syslog", 1 << abi::CAP_SYSLOG),
    ("wake_alarm", 1 << abi::CAP_WAKE_ALARM),
];
pub fn supported(label: Label) -> bool {
    let mac = matches!(label, Label::Biba | Label::Lomac | Label::Mls);
    std::env::consts::OS == if mac { "freebsd" } else { "linux" }
}
/// Privilege sets in kernel bit order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CapabilitySet(u64);
impl Serialize for CapabilitySet {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        wire::write_names(s, self.0, CAPS.iter().copied())
    }
}
impl<'de> Deserialize<'de> for CapabilitySet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        wire::read_names(d, CAPS.iter().copied()).map(Self)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Label {
    Biba,
    /// The signature of a file's contents. A plain hash is not recorded.
    Ima,
    Lomac,
    Mls,
    Selinux,
    Smack,
    SmackExec,
    SmackMmap,
    // After `Smack`, as it needs that label.
    SmackTransmute,
}
impl Label {
    pub const ALL: [Self; 9] = [
        Self::Biba,
        Self::Ima,
        Self::Lomac,
        Self::Mls,
        Self::Selinux,
        Self::Smack,
        Self::SmackExec,
        Self::SmackMmap,
        Self::SmackTransmute,
    ];
    /// The attribute that holds it. FreeBSD only has a name for each label.
    pub fn key(self) -> &'static str {
        match self {
            Self::Biba => "mac.biba",
            Self::Ima => "security.ima",
            Self::Lomac => "mac.lomac",
            Self::Mls => "mac.mls",
            Self::Selinux => "security.selinux",
            Self::Smack => "security.SMACK64",
            Self::SmackExec => "security.SMACK64EXEC",
            Self::SmackMmap => "security.SMACK64MMAP",
            Self::SmackTransmute => "security.SMACK64TRANSMUTE",
        }
    }
    pub fn field(self) -> Fields {
        match self {
            Self::Biba => Fields::BIBA,
            Self::Ima => Fields::IMA,
            Self::Lomac => Fields::LOMAC,
            Self::Mls => Fields::MLS,
            Self::Selinux => Fields::SELINUX,
            Self::Smack => Fields::SMACK,
            Self::SmackExec => Fields::SMACK_EXEC,
            Self::SmackMmap => Fields::SMACK_MMAP,
            Self::SmackTransmute => Fields::SMACK_TRANSMUTE,
        }
    }
    /// Whether such an object can have it.
    pub fn fits(self, kind: Kind) -> bool {
        match self {
            Self::Ima => kind == Kind::File,
            Self::SmackTransmute => kind == Kind::Dir,
            _ => true,
        }
    }
    /// Whether an object can be without it. Where the others are in use, every
    /// object has one.
    pub fn optional(self) -> bool {
        matches!(
            self,
            Self::Ima | Self::SmackExec | Self::SmackMmap | Self::SmackTransmute
        )
    }
}
/// Without a value the object is recorded as not having the label.
pub type Labels = BTreeMap<Label, Option<RawBytes>>;
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Security {
    pub labels: Labels,
    /// The inner `None` records that the file has no capabilities.
    // JSON has only one null, so it cannot hold both.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub capabilities: Option<Option<Capabilities>>,
}
impl Security {
    pub fn validate(&self, kind: Kind) -> Result<()> {
        if self.capabilities.is_some() && kind != Kind::File {
            return Err("capabilities on something other than a file".into());
        }
        for (label, value) in &self.labels {
            let valid = match (label, value.as_ref().map(RawBytes::as_bytes)) {
                (_, None) => label.optional(),
                (Label::SmackTransmute, Some(value)) => value == TRANSMUTES,
                (Label::Ima, Some(value)) => signature(value),
                _ => true,
            };
            if !valid || !label.fits(kind) {
                return Err(format!("invalid {}", label.key()).into());
            }
        }
        Ok(())
    }
    /// Keep recorded values that this inspection could not see.
    pub fn fill(&mut self, previous: &Self) {
        for (label, value) in &previous.labels {
            self.labels.entry(*label).or_insert_with(|| value.clone());
        }
        if self.capabilities.is_none() {
            self.capabilities = previous.capabilities;
        }
    }
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        let differs = |label, value| self.labels.get(label).is_some_and(|v| v != value);
        if other.labels.iter().any(|(k, v)| differs(k, v)) {
            return Err("incompatible labels assignments".into());
        }
        if crate::links::differ(&self.capabilities, &other.capabilities) {
            return Err("incompatible capabilities assignments".into());
        }
        self.fill(other);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn initial_namespace() -> bool {
    // USER_NS_INIT_INO from linux/nsfs.h. A nested namespace may see a
    // revision-3 capability as revision 2 with its binding hidden.
    static INITIAL: OnceLock<bool> = OnceLock::new();
    *INITIAL.get_or_init(|| {
        let Ok(ns) = File::open("/proc/thread-self/ns/user") else {
            return false;
        };
        rustix::fs::fstatfs(&ns).is_ok_and(|s| s.f_type as u32 == abi::NSFS_MAGIC)
            && ns.metadata().is_ok_and(|m| m.ino() == 0xefff_fffd)
    })
}
#[cfg(target_os = "linux")]
pub fn trusted_visible() -> bool {
    // Every inspected file asks, and the process never changes privileges.
    static VISIBLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *VISIBLE.get_or_init(|| {
        initial_namespace()
            && crate::native::thread_number(b"CapEff:", 16)
                .ok()
                .is_some_and(|bits| bits & (1 << abi::CAP_SYS_ADMIN) != 0)
    })
}
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Unrepresentable(&'static str);
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", default, deny_unknown_fields)]
pub struct Capabilities {
    #[serde(skip_serializing_if = "empty")]
    permitted: CapabilitySet,
    #[serde(skip_serializing_if = "empty")]
    inheritable: CapabilitySet,
    #[serde(skip_serializing_if = "empty")]
    effective: bool,
    /// Set when the capabilities count only in one user namespace.
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    root: Option<CapabilityRoot>,
}
crate::wire::strict!(Capabilities, write);
impl Capabilities {
    #[cfg(target_os = "linux")]
    fn native(bytes: &[u8]) -> Result<Self> {
        let (chunks, rest) = bytes.as_chunks::<4>();
        let word = |i: usize| u32::from_le_bytes(chunks[i]);
        if !rest.is_empty() || chunks.is_empty() {
            return Err("malformed file capabilities".into());
        }
        let rev = word(0) & abi::VFS_CAP_REVISION_MASK;
        let expected = match rev {
            abi::VFS_CAP_REVISION_1 => 3,
            abi::VFS_CAP_REVISION_2 => 5,
            abi::VFS_CAP_REVISION_3 => 6,
            _ => return Err("unknown capability revision".into()),
        };
        if chunks.len() != expected
            || word(0) & !(abi::VFS_CAP_REVISION_MASK | abi::VFS_CAP_FLAGS_EFFECTIVE) != 0
        {
            return Err("invalid capability record".into());
        }
        let set = |i: usize| {
            u64::from(word(i))
                | if expected > 3 {
                    u64::from(word(i + 2)) << 32
                } else {
                    0
                }
        };
        let permitted = set(1);
        let inheritable = set(2);
        let known = CAPS.iter().fold(0, |mask, (_, bit)| mask | bit);
        if (permitted | inheritable) & !known != 0 {
            return Err(Unrepresentable("unregistered native capability").into());
        }
        Ok(Self {
            permitted: CapabilitySet(permitted),
            inheritable: CapabilitySet(inheritable),
            effective: word(0) & abi::VFS_CAP_FLAGS_EFFECTIVE != 0,
            root: (expected == 6)
                .then(|| CapabilityRoot::try_from(u64::from(word(5))))
                .transpose()?,
        })
    }
    #[cfg(target_os = "linux")]
    fn bytes(self) -> Vec<u8> {
        let mut header = if self.root.is_some() {
            abi::VFS_CAP_REVISION_3
        } else {
            abi::VFS_CAP_REVISION_2
        };
        if self.effective {
            header |= abi::VFS_CAP_FLAGS_EFFECTIVE;
        }
        [
            header,
            self.permitted.0 as u32,
            self.inheritable.0 as u32,
            (self.permitted.0 >> 32) as u32,
            (self.inheritable.0 >> 32) as u32,
        ]
        .into_iter()
        .chain(self.root.map(|root| root.0))
        .flat_map(u32::to_le_bytes)
        .collect()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u64")]
struct CapabilityRoot(u32);
impl TryFrom<u64> for CapabilityRoot {
    type Error = Unrepresentable;
    fn try_from(id: u64) -> std::result::Result<Self, Self::Error> {
        // Linux drops such a number again, so it could never be restored.
        if id == 0 {
            return Err(Unrepresentable("leave out root 0, it needs no number"));
        }
        if id >= u32::MAX as u64 {
            return Err(Unrepresentable("unmapped capability root"));
        }
        Ok(Self(id as u32))
    }
}
const TRANSMUTES: &[u8] = b"TRUE";
fn signature(value: &[u8]) -> bool {
    // EVM_IMA_XATTR_DIGSIG from security/integrity/integrity.h.
    matches!(value, [3, _, ..])
}
/// The label that a stored value means.
#[cfg(target_os = "linux")]
fn meaning(label: Label, mut native: Vec<u8>) -> Result<Option<Vec<u8>>> {
    match label {
        // The kernel reports SELinux contexts with their terminating zero byte
        // and tools store it. The context itself does not include it.
        Label::Selinux => drop(native.pop_if(|b| *b == 0)),
        Label::Ima if !signature(&native) => return Ok(None),
        // Smack reports a cleared in-memory flag as a zero-length value.
        Label::SmackTransmute if native.is_empty() => return Ok(None),
        Label::SmackTransmute if native != TRANSMUTES => {
            return Err("invalid Smack transmutation".into());
        }
        _ => (),
    }
    Ok(Some(native))
}
#[cfg(target_os = "linux")]
pub const CAPABILITY: &str = "security.capability";
#[cfg(target_os = "linux")]
fn active(label: Label) -> bool {
    match label {
        // The kernel stores it whether or not it checks signatures.
        Label::Ima => true,
        Label::Selinux => listed("selinux"),
        _ => listed("smack"),
    }
}
#[cfg(target_os = "linux")]
fn listed(name: &str) -> bool {
    static MODULES: OnceLock<String> = OnceLock::new();
    let list = MODULES
        .get_or_init(|| std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default());
    list.trim().split(',').any(|m| m == name)
}
#[cfg(target_os = "linux")]
fn live(f: &File, label: Label) -> Result<Option<Vec<u8>>> {
    if !active(label) {
        return Err(Unsupported(label.key().into()).into());
    }
    match get_attribute(f, label.key().as_bytes()) {
        Ok(value) => meaning(label, value),
        Err(rustix::io::Errno::NODATA) => Ok(None),
        // This filesystem has no such labels, which says nothing about the file.
        Err(rustix::io::Errno::NOTSUP) => Err(Unsupported(label.key().into()).into()),
        Err(err) => Err(err.into()),
    }
}
#[cfg(target_os = "freebsd")]
use crate::bsd::labels::live;
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
fn live(_: &File, label: Label) -> Result<Option<Vec<u8>>> {
    Err(Unsupported(label.key().into()).into())
}
#[cfg(target_os = "linux")]
fn observed_capabilities(
    bytes: &[u8],
    global: bool,
    notices: &mut Vec<Notice>,
) -> Result<Option<Capabilities>> {
    if !global {
        notices.push(Notice::Capabilities(
            "the native namespace binding is ambiguous",
        ));
        return Ok(None);
    }
    match Capabilities::native(bytes) {
        Ok(value) => Ok(Some(value)),
        Err(err) => match err.downcast_ref::<Unrepresentable>() {
            Some(reason) => {
                notices.push(Notice::Capabilities(reason.0));
                Ok(None)
            }
            None => Err(err),
        },
    }
}
#[cfg(target_os = "linux")]
pub fn capture(
    f: &File,
    e: &mut crate::entry::Entry,
    fields: Fields,
    notices: &mut Vec<Notice>,
) -> Result<()> {
    for label in Label::ALL {
        if !fields.contains(label.field())
            || !supported(label)
            || !active(label)
            || !label.fits(e.kind)
        {
            continue;
        }
        match live(f, label) {
            // Some filesystems say so about labels that every file has.
            Ok(None) if !label.optional() => (),
            Ok(value) => {
                e.security.labels.insert(label, value.map(Into::into));
            }
            Err(err) if err.is::<Unsupported>() => (),
            Err(err) if crate::report::denied(err.as_ref()) => {
                notices.push(Notice::Unreadable(label.key()));
                e.unknown.set(label.field(), true);
            }
            Err(err) => return Err(err),
        }
    }
    if e.kind == Kind::File && fields.contains(Fields::CAPS) {
        let global = initial_namespace();
        let found = match get_attribute(f, CAPABILITY.as_bytes()) {
            Ok(raw) => observed_capabilities(&raw, global, notices)?.map(Some),
            Err(rustix::io::Errno::NODATA) if global => Some(None),
            // Such a filesystem has none.
            Err(rustix::io::Errno::NOTSUP) => return Ok(()),
            Err(rustix::io::Errno::NODATA) => None,
            Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) => {
                notices.push(Notice::Capabilities("native access was denied"));
                None
            }
            // Their root user has no number in this user namespace.
            Err(rustix::io::Errno::OVERFLOW) => {
                notices.push(Notice::Capabilities("they are for another user namespace"));
                None
            }
            Err(err) => return Err(err.into()),
        };
        e.security.capabilities = found;
        e.unknown.set(Fields::CAPS, found.is_none());
    }
    Ok(())
}
fn label_change(f: &File, label: Label, wanted: Option<&RawBytes>) -> Result<Option<Change>> {
    let before = match live(f, label) {
        // Nothing here can have it, so it is already gone.
        Err(err) if wanted.is_none() && err.is::<Unsupported>() => return Ok(None),
        before => before?,
    };
    let wanted = wanted.map(RawBytes::as_bytes);
    Ok((before.as_deref() != wanted)
        .then(|| Change::Label(label, before, wanted.map(<[u8]>::to_vec))))
}
#[cfg(target_os = "linux")]
pub fn prepare_parent(f: &File, labels: &Labels) -> Result<Vec<Change>> {
    let transmute = Label::SmackTransmute;
    // Without Smack a new child inherits nothing from these.
    if !active(transmute) {
        return Ok(vec![]);
    }
    // A transmuting directory supplies its own label at creation.
    let transmutes = match labels.get(&transmute) {
        Some(value) => value.is_some(),
        None => match live(f, transmute) {
            Err(err) if err.is::<Unsupported>() => false,
            found => found?.is_some(),
        },
    };
    let mut changes = vec![];
    for (label, value) in labels {
        if *label == transmute || *label == Label::Smack && transmutes {
            changes.extend(label_change(f, *label, value.as_ref())?);
        }
    }
    Ok(changes)
}
/// Each label on its own, so that one refused leaves the others.
pub fn plan_labels(f: &File, labels: &Labels) -> Vec<Result<Vec<Change>>> {
    let labels = labels.iter();
    labels
        .map(|(label, value)| label_change(f, *label, value.as_ref()).map(Vec::from_iter))
        .collect()
}
#[cfg(target_os = "linux")]
pub fn plan_capabilities(
    f: &File,
    desired: Option<Capabilities>,
    reown: bool,
) -> Result<Option<Change>> {
    let current = match get_attribute(f, CAPABILITY.as_bytes()) {
        Ok(raw) => Some(raw),
        Err(rustix::io::Errno::NODATA) => None,
        Err(rustix::io::Errno::NOTSUP) if desired.is_some() => {
            return Err(Unsupported("file capabilities".into()).into());
        }
        Err(rustix::io::Errno::NOTSUP) => None,
        Err(err) => return Err(err.into()),
    };
    if !initial_namespace() && (current.is_some() || desired.is_some()) {
        return Err("cannot establish file capability scope".into());
    }
    let same = match (&desired, &current) {
        (None, None) => true,
        // An identity change clears a matching set, so install it again.
        (Some(desired), Some(raw)) => !reown && Capabilities::native(raw)? == *desired,
        _ => false,
    };
    Ok((!same).then(|| Change::Capabilities(desired.map(Capabilities::bytes))))
}
#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn caps(v: Value) -> Capabilities {
        serde_json::from_value(v).unwrap()
    }
    #[test]
    fn capability_comparison_normalizes_old_width_but_preserves_scope() -> Result<()> {
        let mut old = abi::VFS_CAP_REVISION_1.to_le_bytes().to_vec();
        old.extend_from_slice(&(1u32 << abi::CAP_CHOWN).to_le_bytes());
        old.extend_from_slice(&0u32.to_le_bytes());
        let current = Capabilities::native(&old)?;
        assert_eq!(current, caps(json!({"permitted":["chown"]})));
        assert_ne!(current, caps(json!({"permitted":["chown"],"root":1})));
        assert!(serde_json::from_value::<Capabilities>(json!({"root":0})).is_err());
        Ok(())
    }

    #[test]
    fn selinux_context_ignores_only_its_terminator() {
        for (label, stored, value) in [
            (Label::Selinux, "a:b:c:s0", Some("a:b:c:s0")),
            (Label::Selinux, "a:b:c:s0\0", Some("a:b:c:s0")),
            (Label::Selinux, "x\0\0", Some("x\0")),
            (Label::Smack, "x\0", Some("x\0")),
            (Label::SmackTransmute, "TRUE", Some("TRUE")),
            (Label::SmackTransmute, "", None),
            (Label::Ima, "\x03\x02signed", Some("\x03\x02signed")),
            (Label::Ima, "\x04\x04hash", None),
            (Label::Ima, "\x03", None),
        ] {
            let found = meaning(label, stored.into()).unwrap();
            assert_eq!(found, value.map(|v| v.as_bytes().to_vec()));
        }
        assert!(meaning(Label::SmackTransmute, b"FALSE".to_vec()).is_err());
    }

    #[test]
    fn labels_are_planned_separately() -> Result<()> {
        let label = |(label, value): (Label, &str)| (label, Some(value.into()));
        let labels = [
            (Label::Selinux, "a"),
            (Label::Smack, "b"),
            (Label::SmackTransmute, "TRUE"),
        ];
        let rows = plan_labels(&File::open(".")?, &labels.map(label).into());
        assert_eq!(rows.len(), 3);
        assert!(
            rows.iter()
                .any(|r| matches!(r, Err(e) if e.is::<Unsupported>()))
        );
        Ok(())
    }

    #[test]
    fn scoped_capabilities_round_trip() -> Result<()> {
        for v in [
            json!({}),
            json!({"root":1}),
            json!({"permitted":["chown","net_bind_service","wake_alarm"],"inheritable":["audit_read","sys_admin"],"effective":true,"root":100000}),
        ] {
            let bytes = caps(v.clone()).bytes();
            assert_eq!(json!(Capabilities::native(&bytes)?), v);
            for i in 0..bytes.len() {
                assert!(Capabilities::native(&bytes[..i]).is_err())
            }
        }
        let mut bytes = caps(json!({})).bytes();
        bytes[15] = 128;
        assert!(Capabilities::native(&bytes).is_err());
        let mut notices = vec![];
        assert!(observed_capabilities(&bytes, true, &mut notices)?.is_none());
        assert!(observed_capabilities(&bytes, false, &mut notices)?.is_none());
        assert_eq!(notices.len(), 2);
        assert!(observed_capabilities(&bytes[..3], true, &mut notices).is_err());
        let old = Security {
            capabilities: Some(Some(caps(json!({"permitted":["chown"]})))),
            ..Security::default()
        };
        let mut current = Security::default();
        current.fill(&old);
        assert_eq!(current, old);
        current.capabilities = Some(None);
        current.fill(&old);
        assert_eq!(current.capabilities, Some(None));
        assert!(current.merge(&old).is_err());
        Ok(())
    }
}
