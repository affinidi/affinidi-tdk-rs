//! How many keys a DID document may list, and a reader that decodes each of
//! them at most once.
//!
//! A document over a limit is refused as a whole. A list is never cut short: a
//! reader of the rest would miss a key without knowing it, such as the
//! post-quantum key that a sender must use.

use std::{cell::RefCell, collections::HashMap, rc::Rc};

use serde_json::Value;

use crate::{
    Document, DocumentError, DocumentExt,
    document::absolutize_reference,
    verification_method::{VerificationMethod, VerificationRelationship},
};

/// The most entries of one verification relationship, such as `keyAgreement`.
/// An entry listed twice counts twice.
pub const MAX_LISTED_KEYS: usize = 64;
/// The most entries of one verification relationship that may name a long key
/// ([`LONG_KEY_CHARS`]), as post-quantum keys are.
pub const MAX_LISTED_LONG_KEYS: usize = 8;
/// The most methods in `verificationMethod`: as many as the five relationships
/// can list together.
pub const MAX_VERIFICATION_METHODS: usize = 5 * MAX_LISTED_KEYS;
/// The most methods in `verificationMethod` that may hold a long key.
pub const MAX_LONG_VERIFICATION_METHODS: usize = 5 * MAX_LISTED_LONG_KEYS;
/// A key of more characters is long. An Ed25519, X25519 or P-256 key has about
/// 50 in `publicKeyMultibase`.
pub const LONG_KEY_CHARS: usize = 200;

fn is_long(vm: &VerificationMethod) -> bool {
    ["publicKeyMultibase", "publicKeyBase58"]
        .iter()
        .filter_map(|name| vm.property_set.get(*name).and_then(Value::as_str))
        .any(|text| text.len() > LONG_KEY_CHARS)
}

fn check(name: &'static str, entries: usize, max: usize) -> Result<(), DocumentError> {
    if entries > max {
        return Err(DocumentError::TooManyKeys { name, entries, max });
    }
    Ok(())
}

fn check_long(name: &'static str, entries: usize, max: usize) -> Result<(), DocumentError> {
    if entries > max {
        return Err(DocumentError::TooManyLongKeys { name, entries, max });
    }
    Ok(())
}

impl Document {
    /// Whether the document lists no more keys than a reader has to accept:
    /// [`MAX_LISTED_KEYS`] entries in each verification relationship, of which
    /// [`MAX_LISTED_LONG_KEYS`] long ones, and [`MAX_VERIFICATION_METHODS`]
    /// methods, of which [`MAX_LONG_VERIFICATION_METHODS`] long ones.
    ///
    /// No key is decoded. The DID resolver checks every document it returns;
    /// call this for one that comes another way, before reading its keys.
    ///
    /// # Errors
    /// [`DocumentError::TooManyKeys`] or [`DocumentError::TooManyLongKeys`],
    /// which name the list and its limit.
    pub fn check_key_limits(&self) -> Result<(), DocumentError> {
        let lists = [
            ("authentication", &self.authentication),
            ("assertionMethod", &self.assertion_method),
            ("keyAgreement", &self.key_agreement),
            ("capabilityInvocation", &self.capability_invocation),
            ("capabilityDelegation", &self.capability_delegation),
        ];
        // The counts first: looking up what an entry names takes longer.
        let methods = &self.verification_method;
        check(
            "verificationMethod",
            methods.len(),
            MAX_VERIFICATION_METHODS,
        )?;
        for (name, list) in lists {
            check(name, list.len(), MAX_LISTED_KEYS)?;
        }
        let long = methods.iter().filter(|vm| is_long(vm)).count();
        check_long("verificationMethod", long, MAX_LONG_VERIFICATION_METHODS)?;
        for (name, list) in lists {
            let long = list
                .iter()
                .filter(|entry| match entry {
                    VerificationRelationship::VerificationMethod(vm) => is_long(vm),
                    VerificationRelationship::Reference(_) if long == 0 => false,
                    VerificationRelationship::Reference(id) => self
                        .get_verification_method(id)
                        .or_else(|| {
                            let id = absolutize_reference(id, self.id.as_str())?;
                            self.get_verification_method(&id)
                        })
                        .is_some_and(is_long),
                })
                .count();
            check_long(name, long, MAX_LISTED_LONG_KEYS)?;
        }
        Ok(())
    }
}

/// A public key as [`VerificationMethod::decode_public_key`] returns it: its
/// multicodec and its bytes.
pub type DecodedKey = (u64, Vec<u8>);

/// The keys of one document, each decoded when it is first asked for and kept
/// for the next time.
///
/// For a reader that looks through a document's lists, perhaps several times.
/// The document is within the limits of [`Document::check_key_limits`].
#[derive(Debug)]
pub struct DocumentKeys<'a> {
    doc: &'a Document,
    // By the method's address: it is borrowed for as long as this lives, and
    // two methods may have the same id.
    decoded: RefCell<HashMap<*const VerificationMethod, Option<Rc<DecodedKey>>>>,
}

impl<'a> DocumentKeys<'a> {
    /// A reader of `doc`'s keys.
    ///
    /// # Errors
    /// Those of [`Document::check_key_limits`].
    pub fn new(doc: &'a Document) -> Result<Self, DocumentError> {
        doc.check_key_limits()?;
        Ok(Self {
            doc,
            decoded: RefCell::default(),
        })
    }

    /// The document.
    pub fn document(&self) -> &'a Document {
        self.doc
    }

    /// The method that `entry` names or holds. `None` for a reference to a
    /// method the document does not have.
    pub fn method(&self, entry: &'a VerificationRelationship) -> Option<&'a VerificationMethod> {
        match entry {
            VerificationRelationship::VerificationMethod(vm) => Some(vm),
            VerificationRelationship::Reference(id) => self.doc.get_verification_method(id),
        }
    }

    /// The public key of `vm`, a method of this document. `None` when it
    /// cannot be decoded.
    pub fn key(&self, vm: &'a VerificationMethod) -> Option<Rc<DecodedKey>> {
        self.decoded
            .borrow_mut()
            .entry(std::ptr::from_ref(vm))
            .or_insert_with(|| vm.decode_public_key().ok().map(Rc::new))
            .clone()
    }

    /// The methods that `entries` name and whose key can be decoded, with that
    /// key, in the order of the list. A key is decoded when its turn comes.
    pub fn listed(
        &self,
        entries: &'a [VerificationRelationship],
    ) -> impl Iterator<Item = (&'a VerificationMethod, Rc<DecodedKey>)> {
        entries.iter().filter_map(|entry| {
            let vm = self.method(entry)?;
            Some((vm, self.key(vm)?))
        })
    }
}
