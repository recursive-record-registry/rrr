use crate::cbor::{
    self, HasHeadersExt, TAG_RRR_FRAGMENT, TAG_RRR_SEGMENT, TAG_SELF_DESCRIBED_CBOR,
};
use crate::crypto::encryption::{self, EncryptionAlgorithm};
use crate::crypto::signature::{SigningKey, VerifyingKey};
use crate::error::{Error, Result};
use crate::record::{HashedRecordKey, RecordKey};
use crate::registry::{Registry, RegistryConfigKdf};
use crate::utils::blocking_io::encode_blocking;
use crate::utils::fd_lock::FileLock;
use crate::utils::serde::{BytesOrAscii, BytesOrHexString, Secret};
use async_fd_lock::LockRead;
use coset::cbor::tag;
use coset::TaggedCborSerializable;
use coset::{
    iana::{Algorithm, CoapContentFormat},
    AsCborValue, CborSerializable, CoseEncrypt0, CoseSign, CoseSignatureBuilder, HeaderBuilder,
};
use derive_more::{Deref, DerefMut};
use itertools::Itertools;
#[cfg(feature = "proptest")]
use proptest::{arbitrary::any, collection::vec, prop_compose};
use serde::{Deserialize, Serialize};
use std::fmt::Display;
use std::io::Cursor;
use std::ops::{Deref, DerefMut};
use std::{borrow::Cow, fmt::Debug};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncWrite};
use tracing::{instrument, warn};
use zeroize::{Zeroize, ZeroizeOnDrop};

// /// A UTF-8 string with no `'/'` characters.
// /// The forward slash character is not allowed, so that record paths can be created by joining names
// /// with the forward slash as a separator.
// pub struct RecordName(String);

// pub struct RecordNameContainsForwardSlash;

// impl TryFrom<String> for RecordName {
//     type Error = RecordNameContainsForwardSlash;

//     fn try_from(string: String) -> std::prelude::v1::Result<Self, RecordNameContainsForwardSlash> {
//         if string.chars().any(|c| c == '/') {
//             Err(RecordNameContainsForwardSlash)
//         } else {
//             Ok(RecordName(string))
//         }
//     }
// }

// impl Deref for RecordName {
//     type Target = str;

//     fn deref(&self) -> &Self::Target {
//         &self.0
//     }
// }

#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FragmentKey {
    /// The output of the slow password hashing function.
    pub hashed_record_key: HashedRecordKey,
    pub fragment_parameters: KdfUsageFragmentParameters,
}

impl FragmentKey {
    pub async fn derive_file_name(
        &self,
        kdf_params: &RegistryConfigKdf,
    ) -> Result<FragmentFileNameBytes> {
        self.hashed_record_key
            .derive_fragment_file_name(kdf_params, &self.fragment_parameters)
            .await
    }

    pub async fn derive_file_tag(
        &self,
        kdf_params: &RegistryConfigKdf,
    ) -> Result<FragmentFileTagBytes> {
        self.hashed_record_key
            .derive_fragment_file_tag(kdf_params, &self.fragment_parameters)
            .await
    }

    pub async fn derive_encryption_key(
        &self,
        kdf_params: &RegistryConfigKdf,
        encryption_algorithm: &EncryptionAlgorithm,
    ) -> Result<FragmentEncryptionKeyBytes> {
        self.hashed_record_key
            .derive_fragment_encryption_key(
                kdf_params,
                encryption_algorithm,
                &self.fragment_parameters,
            )
            .await
    }
}

#[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum KdfUsage {
    Custom(BytesOrHexString<Vec<u8>>),
    SuccessionNonce {},
    Fragment {
        usage: KdfUsageFragmentUsage,
        parameters: KdfUsageFragmentParameters,
    },
}

#[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum KdfUsageFragmentUsage {
    Custom(BytesOrHexString<Vec<u8>>),
    EncryptionKey {},
    FileName {},
    FileTag {},
}

#[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
#[derive(Clone, Debug, Serialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct KdfUsageFragmentParameters {
    // Flattens fields of `RecordParameters` with the prefix `record_` prepended to each field.
    #[serde(flatten, with = "prefix_record")]
    pub record_parameters: RecordParameters,
    pub segment_index: SegmentIndex,
}

serde_with::with_prefix!(prefix_record "record_");

#[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
#[derive(Clone, Debug, Serialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecordParameters {
    pub version: RecordVersion,
    pub collision_index: CollisionIndex,
}

newtype! {
    #[doc = "
        Records are made up of one or more segments/fragments.
        This number identifies a record's segments/fragments.
    "]
    #[derive(Debug)]
    #[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
    pub SegmentIndex(pub u64);
}

newtype! {
    #[doc = "
        Records are versioned, so that updated versions of records can be published.
        Each version of a record is encrypted with its own keys. Publishing different contents
        under an already published version reuses that version's keys. AES-GCM-SIV keeps this
        from compromising confidentiality, but readers holding the earlier contents can tell
        that they changed, so publish a new version instead.
    "]
    #[derive(Debug)]
    #[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
    pub RecordVersion(pub u64);
}

newtype! {
    #[doc = "
        Used to resolve collisions in file names. Starts at 0, and is incremented if a collision is
        encountered for any of the record fragments. It is assumed that for each version of a
        record, a single collision index is chosen. In other words, for a given record version,
        record fragments with varying collision indices should **not** exist. This fact is used to
        optimize record browsing, such that only the record with the lowest collision index is
        shown, and record fragments with higher collision indices are not even considered.
    "]
    #[derive(Debug)]
    #[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
    pub CollisionIndex(pub u64);
}

#[derive(Clone, PartialEq, Eq, Debug, Zeroize, ZeroizeOnDrop)]
pub struct FragmentFileNameBytes(pub BytesOrHexString<Box<[u8]>>);

impl Deref for FragmentFileNameBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for FragmentFileNameBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Display for FragmentFileNameBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02x}.cbor", self.0.iter().format(""))
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Zeroize, ZeroizeOnDrop)]
pub struct FragmentEncryptionKeyBytes(pub Secret<Box<[u8]>>);

impl Deref for FragmentEncryptionKeyBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for FragmentEncryptionKeyBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Zeroize, ZeroizeOnDrop)]
pub struct FragmentFileTagBytes(pub BytesOrHexString<Box<[u8]>>);

impl Deref for FragmentFileTagBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for FragmentFileTagBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// A CBOR map of metadata.
#[derive(Clone, Debug, Default, Deref, DerefMut, PartialEq, Serialize, Deserialize)]
pub struct SegmentMetadata(pub cbor::Map);

impl SegmentMetadata {
    pub const KEY_FILE_TAG: u64 = 1;
    pub const KEY_LAST: u64 = 2;

    pub fn get_file_tag(&self) -> Result<FragmentFileTagBytes> {
        let tag_bytes = self
            .get(Self::KEY_FILE_TAG)
            .ok_or(Error::MalformedSegment)?
            .as_bytes()
            .ok_or(Error::MalformedSegment)?
            .clone()
            .into();

        Ok(FragmentFileTagBytes(BytesOrHexString(tag_bytes)))
    }

    pub fn insert_file_tag(&mut self, tag: FragmentFileTagBytes) -> Option<cbor::Value> {
        self.insert(Self::KEY_FILE_TAG, cbor::Value::Bytes(tag.as_ref().into()))
    }

    pub fn shift_remove_file_tag(&mut self) -> Option<cbor::Value> {
        self.shift_remove(Self::KEY_FILE_TAG)
    }

    pub fn get_last(&self) -> Result<bool> {
        let Some(value) = self.get(Self::KEY_LAST) else {
            return Ok(false);
        };
        let last = value.as_bool().ok_or_else(|| Error::MalformedSegment)?;

        Ok(last)
    }

    pub fn insert_last(&mut self) -> Option<cbor::Value> {
        self.insert(Self::KEY_LAST, true)
    }

    pub fn shift_remove_last(&mut self) -> Option<cbor::Value> {
        self.shift_remove(Self::KEY_LAST)
    }
}

#[cfg(feature = "proptest")]
prop_compose! {
    pub fn arb_segment_metadata(
        kdf: &RegistryConfigKdf,
    )(
        file_tag in vec(any::<u8>(), kdf.get_file_tag_length_in_bytes() as usize),
        last in any::<bool>(),
    ) -> SegmentMetadata {
        let mut result = SegmentMetadata::default();

        result.insert_file_tag(FragmentFileTagBytes(BytesOrHexString(file_tag.into())));

        if last {
            result.insert_last();
        }

        result
    }
}

pub type SegmentData = BytesOrAscii<Vec<u8>, 32>;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct SegmentSerde<'a>(Cow<'a, SegmentMetadata>, Cow<'a, SegmentData>);

/// A record, loaded from its CBOR representation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Segment {
    pub metadata: SegmentMetadata,
    pub data: SegmentData,
}

#[cfg(feature = "proptest")]
prop_compose! {
    pub fn arb_segment(
        kdf: &RegistryConfigKdf,
    )(
        metadata in arb_segment_metadata(kdf),
        data in any::<SegmentData>(),
    ) -> Segment {
        Segment {
            metadata, data
        }
    }
}

impl Serialize for Segment {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        tag::Accepted::<_, TAG_RRR_SEGMENT>(SegmentSerde::from(self)).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Segment {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        tag::Accepted::<SegmentSerde, TAG_RRR_SEGMENT>::deserialize(deserializer)
            .map(|tag::Accepted(segment)| segment.into())
    }
}

impl From<SegmentSerde<'_>> for Segment {
    fn from(value: SegmentSerde) -> Self {
        Self {
            metadata: value.0.into_owned(),
            data: value.1.into_owned(),
        }
    }
}

impl From<Segment> for SegmentSerde<'static> {
    fn from(value: Segment) -> Self {
        Self(Cow::Owned(value.metadata), Cow::Owned(value.data))
    }
}

impl<'a> From<&'a Segment> for SegmentSerde<'a> {
    fn from(value: &'a Segment) -> Self {
        Self(Cow::Borrowed(&value.metadata), Cow::Borrowed(&value.data))
    }
}

impl Segment {
    /// Creates a segment of a record, as saved by
    /// [`Record::write_version`](super::Record::write_version).
    pub(crate) fn new(file_tag: FragmentFileTagBytes, data: Vec<u8>, last: bool) -> Self {
        let mut metadata = SegmentMetadata::default();

        metadata.insert_file_tag(file_tag);

        if last {
            metadata.insert_last();
        }

        Self {
            metadata,
            data: BytesOrAscii(data),
        }
    }

    /// Serializes the segment into the plaintext of an encrypted fragment, before it is padded.
    fn to_plaintext(&self) -> Result<Vec<u8>> {
        cbor::Value::serialized(self)
            .map_err(Error::Cbor)?
            .to_vec()
            .map_err(Error::Coset)
    }

    /// Measures the length of the plaintext of an encrypted fragment, before it is padded, that
    /// holds a segment with `data_length` bytes of data.
    ///
    /// This serializes a segment with placeholder contents, assuming that the length depends only on
    /// the lengths of the file tag and the data, and not on their contents. That holds because both
    /// are serialized as CBOR byte strings, which store the bytes as they are.
    /// If it did not hold, [`write_fragment`](Self::write_fragment) could still fail with
    /// [`Error::SegmentTooLarge`], after the record being overwritten has already been removed.
    pub(crate) fn plaintext_length(
        kdf_params: &RegistryConfigKdf,
        data_length: usize,
        last: bool,
    ) -> Result<usize> {
        let file_tag = vec![0_u8; kdf_params.get_file_tag_length_in_bytes() as usize];
        let file_tag = FragmentFileTagBytes(BytesOrHexString(file_tag.into()));
        let segment = Self::new(file_tag, vec![0_u8; data_length], last);

        Ok(segment.to_plaintext()?.len())
    }

    /// Finds the largest number of data bytes, up to `data_length_limit`, that a segment can hold
    /// so that its [`plaintext_length`](Self::plaintext_length) does not exceed
    /// `max_plaintext_length`. Returns `None` if not even an empty segment fits.
    ///
    /// This is a binary search, which assumes that adding data never makes the plaintext shorter.
    /// If that did not hold, the result might not be the largest possible, but it would still fit,
    /// because only lengths that have been measured to fit are returned.
    pub(crate) fn max_data_length(
        kdf_params: &RegistryConfigKdf,
        max_plaintext_length: u64,
        last: bool,
        data_length_limit: usize,
    ) -> Result<Option<usize>> {
        let fits = |data_length| -> Result<bool> {
            let plaintext_length = Self::plaintext_length(kdf_params, data_length, last)?;
            Ok(plaintext_length as u64 <= max_plaintext_length)
        };
        // The plaintext contains the data, so it cannot be shorter.
        let mut upper_bound = usize::try_from(max_plaintext_length)
            .unwrap_or(usize::MAX)
            .min(data_length_limit);

        // Avoid the search when the limit fits, as is the case for records of a single segment.
        if fits(upper_bound)? {
            return Ok(Some(upper_bound));
        }

        if !fits(0)? {
            return Ok(None);
        }

        // `lower_bound` has always been measured to fit. Nothing above `upper_bound` fits, assuming
        // that adding data never makes the plaintext shorter.
        let mut lower_bound = 0;

        while lower_bound < upper_bound {
            let middle = lower_bound + (upper_bound - lower_bound).div_ceil(2);

            if fits(middle)? {
                lower_bound = middle;
            } else {
                upper_bound = middle - 1;
            }
        }

        Ok(Some(lower_bound))
    }

    #[instrument]
    pub async fn read_fragment_from_stream(
        verifying_keys: &[VerifyingKey],
        kdf_params: &RegistryConfigKdf,
        mut read: impl AsyncRead + Unpin + Send + Debug,
        fragment_key: &FragmentKey,
    ) -> Result<FragmentReadFromStreamSuccess> {
        let input_value = {
            let mut input_bytes = Vec::new();
            read.read_to_end(&mut input_bytes).await?;
            cbor::Value::from_slice(&input_bytes).map_err(Error::Coset)?
        };

        // Unwrap recommended self-described CBOR tag.
        let input_value = match input_value {
            cbor::Value::Tag(tag, input_value) if tag == TAG_SELF_DESCRIBED_CBOR => *input_value,
            input_value => input_value,
        };

        // Unwrap recommended RRR fragment CBOR tag.
        let input_value = match input_value {
            cbor::Value::Tag(tag, input_value) if tag == TAG_RRR_FRAGMENT => *input_value,
            input_value => input_value,
        };

        // Check the cryptographic signatures of the fragment.
        let input_value = match input_value {
            cbor::Value::Tag(tag, input_value) if tag == CoseSign::TAG => {
                let signed = CoseSign::from_cbor_value(*input_value).map_err(Error::Coset)?;

                signed.ensure_no_critical_fields()?;

                for verifying_key in verifying_keys {
                    let verified = (0..signed.signatures.len()).any(|signature_index| {
                        signed
                            .verify_signature(signature_index, &[], |signature, data| {
                                verifying_key.try_verify(signature, data)
                            })
                            .is_ok()
                    });

                    if !verified {
                        return Err(Error::SignatureVerificationFailed);
                    }
                }

                let payload = signed.payload.ok_or(Error::MalformedSegment)?;

                cbor::Value::from_slice(&payload).map_err(Error::Coset)?
            }
            input_value => {
                // The fragment is not cryptographically signed.
                if !verifying_keys.is_empty() {
                    return Err(Error::SignatureVerificationFailed);
                }

                input_value
            }
        };

        // Decrypt the fragment, if necessary.
        let (input_value, encryption_algorithm) = match input_value {
            cbor::Value::Tag(tag, input_value) if tag == CoseEncrypt0::TAG => {
                let encrypted =
                    CoseEncrypt0::from_cbor_value(*input_value).map_err(Error::Coset)?;

                encrypted.ensure_no_critical_fields()?;

                let encryption_algorithm: EncryptionAlgorithm = encrypted
                    .protected
                    .header
                    .alg
                    .as_ref()
                    .or(encrypted.unprotected.alg.as_ref())
                    .ok_or_else(|| Error::UnrecognizedEncryptionAlgorithm { alg: None })
                    .and_then(|alg| {
                        alg.clone()
                            .try_into()
                            .map_err(|_| Error::UnrecognizedEncryptionAlgorithm {
                                alg: Some(alg.clone()),
                            })
                    })?;
                let encryption_key = fragment_key
                    .derive_encryption_key(kdf_params, &encryption_algorithm)
                    .await?;
                let plaintext = encrypted.decrypt_ciphertext(
                    &[],
                    || Error::MalformedFragment,
                    |ciphertext, aad| {
                        encryption::decrypt(&encryption_algorithm, &encryption_key, ciphertext, aad)
                            .map_err(Error::from)
                    },
                )?;

                let mut plaintext_cursor = Cursor::new(plaintext.as_slice());
                let plaintext_value: cbor::Value =
                    coset::cbor::de::from_reader(&mut plaintext_cursor).map_err(Error::CborDe)?;

                if (plaintext_cursor.position() as usize) < plaintext.len() {
                    for byte in &plaintext[plaintext_cursor.position() as usize..] {
                        if *byte != 0 {
                            return Err(Error::MalformedFragment);
                        }
                    }
                }

                (plaintext_value, Some(encryption_algorithm))
            }
            input_value => {
                // The fragment is not encrypted.
                (input_value, None)
            }
        };

        let segment = input_value.deserialized::<Self>().map_err(Error::Cbor)?;

        // Check file tag.
        {
            let fragment_file_tag = fragment_key.derive_file_tag(kdf_params).await?;
            let found_file_tag = segment.metadata.get_file_tag()?;

            if found_file_tag != fragment_file_tag {
                Err(Error::FileTagMismatch)?;
            }
        }

        Ok(FragmentReadFromStreamSuccess {
            segment,
            encryption_algorithm,
        })
    }

    #[instrument]
    pub async fn read_fragment<L>(
        registry: &Registry<L>,
        fragment_key: &FragmentKey,
    ) -> Result<FragmentReadSuccess>
    where
        L: FileLock,
    {
        let fragment_file_name = fragment_key.derive_file_name(&registry.config.kdf).await?;
        let fragment_path = registry.get_fragment_path(&fragment_file_name);
        let fragment_file = File::open(&fragment_path).await?;
        let fragment_file_guard = fragment_file.lock_read().await?;
        let segment = Self::read_fragment_from_stream(
            &registry.config.verifying_keys,
            &registry.config.kdf,
            fragment_file_guard,
            fragment_key,
        )
        .await?;

        Ok(FragmentReadSuccess {
            segment: segment.segment,
            encryption_algorithm: segment.encryption_algorithm,
            fragment_file_name,
        })
    }

    #[instrument]
    pub async fn write_fragment(
        &self,
        signing_keys: &[SigningKey],
        kdf_params: &RegistryConfigKdf,
        write: impl AsyncWrite + AsyncSeek + Unpin + Send + Debug,
        fragment_key: &FragmentKey,
        encryption_algorithm: Option<&SegmentEncryption>,
    ) -> Result<()> {
        // Encrypt the fragment data, if an encryption algorithm was provided.
        let output_value = if let Some(encryption) = encryption_algorithm {
            let plaintext = {
                let mut plaintext = self.to_plaintext()?;
                let padding_length = u64::try_from(plaintext.len())
                    .ok()
                    .and_then(|plaintext_length| {
                        encryption.padding_to_bytes.checked_sub(plaintext_length)
                    })
                    .ok_or_else(|| Error::SegmentTooLarge {
                        length: plaintext.len() as u64,
                        max_length: encryption.padding_to_bytes,
                    })?;
                plaintext.extend(std::iter::repeat_n(0_u8, padding_length as usize));
                plaintext
            };
            let encryption_key = fragment_key
                .derive_encryption_key(kdf_params, &encryption.algorithm)
                .await?;
            let encrypted = coset::CoseEncrypt0Builder::new()
                .protected(
                    HeaderBuilder::new()
                        // Placed in the `protected` fields according to
                        // https://datatracker.ietf.org/doc/html/rfc8152#section-3.1
                        .algorithm_label(encryption.algorithm.into())
                        // .content_type("application/binary".to_string()) // TODO
                        .build(),
                )
                .try_create_ciphertext(
                    &plaintext,
                    &[],
                    |plaintext, aad| {
                        encryption::encrypt(&encryption.algorithm, &encryption_key, plaintext, aad)
                    },
                )?
                .build();
            let untagged = encrypted.to_cbor_value().map_err(Error::Coset)?;

            cbor::Value::Tag(CoseEncrypt0::TAG, Box::new(untagged))
        } else {
            warn!("Record fragment is being written without encryption! This means that it will not be possible to recover the contents of the record without knowing its key!");
            cbor::Value::serialized(self).map_err(Error::Cbor)?
        };

        // Sign the fragment data, if signing keys were provided.
        let output_value = if !signing_keys.is_empty() {
            let plaintext = output_value.to_vec().map_err(Error::Coset)?;
            let mut builder = coset::CoseSignBuilder::new().payload(plaintext);
            for signing_key in signing_keys {
                builder = builder.try_add_created_signature(
                    CoseSignatureBuilder::new()
                        .protected(
                            HeaderBuilder::new()
                                .content_format(CoapContentFormat::CoseEncrypt0)
                                .algorithm(Algorithm::EdDSA)
                                .build(),
                        )
                        .build(),
                    &[],
                    |data| signing_key.try_sign(data),
                )?;
            }
            let signed = builder.build();
            let untagged = signed.to_cbor_value().map_err(Error::Coset)?;

            cbor::Value::Tag(CoseSign::TAG, Box::new(untagged))
        } else {
            warn!("Record fragment is being written without any cryptographic signatures! This means that it will not be possible to verify that it was created by you!");
            output_value
        };

        // Add RRR fragment CBOR tag for persistent storage.
        let output_value = cbor::Value::Tag(TAG_RRR_FRAGMENT, Box::new(output_value));

        // Add self-described CBOR tag for persistent storage.
        let output_value = cbor::Value::Tag(TAG_SELF_DESCRIBED_CBOR, Box::new(output_value));

        // Write the result to the output.
        encode_blocking(write, move |pipe| {
            coset::cbor::into_writer(&output_value, pipe).map_err(Error::CborSer)
        })
        .await
    }
}

#[derive(Debug, Clone, Deref, DerefMut, PartialEq)]
pub struct FragmentReadFromStreamSuccess {
    #[deref]
    #[deref_mut]
    pub segment: Segment,
    pub encryption_algorithm: Option<EncryptionAlgorithm>,
}

#[derive(Debug, Clone, Deref, DerefMut, PartialEq)]
pub struct FragmentReadSuccess {
    #[deref]
    #[deref_mut]
    pub segment: Segment,
    pub encryption_algorithm: Option<EncryptionAlgorithm>,
    pub fragment_file_name: FragmentFileNameBytes,
}

/// Data known when opening a record.
#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct SegmentContext {
    pub record_key: RecordKey,
    pub fragment_key: FragmentKey,
}

#[derive(Debug)]
pub struct SegmentWithContext<'record> {
    // TODO: Zeroize, ZeroizeOnDrop
    pub record: Cow<'record, Segment>,
    pub context: SegmentContext,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
pub struct SegmentEncryption {
    pub algorithm: EncryptionAlgorithm,
    #[cfg_attr(feature = "proptest", strategy(256..=2048_u64))]
    pub padding_to_bytes: u64,
}
