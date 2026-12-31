use crate::cbor::{self, TAG_RRR_RECORD};
use crate::crypto::encryption::EncryptionAlgorithm;
use crate::error::{Error, GenericError, InvalidParameterError, IoResultExt, Result};
use crate::registry::{Registry, RegistryConfigKdf};
use crate::utils::fd_lock::{FileLock, WriteLock};
use crate::utils::serde::{BytesOrAscii, BytesOrHexString, Secret};
use async_fd_lock::LockWrite;
#[cfg(feature = "proptest")]
use chrono::NaiveDate;
use chrono::{DateTime, FixedOffset, TimeZone};
use coset::cbor::tag;
use coset::cbor::value::Integer;
use derive_more::{Deref, DerefMut};
use futures::{Stream, StreamExt, pin_mut};
use itertools::Itertools;
#[cfg(feature = "proptest")]
use proptest::{
    arbitrary::Arbitrary,
    prop_compose,
    strategy::{BoxedStrategy, Strategy},
};
use segment::{
    CollisionIndex, FragmentFileNameBytes, FragmentKey, KdfUsageFragmentParameters,
    RecordParameters, RecordVersion, Segment, SegmentEncryption,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Display;
use std::iter;
use std::ops::{Deref, DerefMut};
use std::{borrow::Cow, fmt::Debug, io::Cursor};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tracing::{Level, debug, info, instrument, trace, warn};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub mod segment;

mod key;
mod options;
mod path;

pub use key::*;
pub use options::*;
pub use path::*;

/// The salt a record's name is hashed with, see [`RecordKey`].
///
/// The salt of the root record is specified by the public registry config. It may be any value, but
/// should be unique to the registry, so that guesses of record names cannot be reused across
/// registries.
/// All other salts are derived from the hashed key of the parent record, and shared by all of its
/// children. Unlike the root salt, they must be kept **secret**: knowing one is enough to guess the
/// names of those children, without knowing the name of the parent.
#[derive(Clone, PartialEq, Eq, Debug, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct RecordSalt(pub(crate) Secret<BytesOrHexString<Box<[u8]>>>);

impl Deref for RecordSalt {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for RecordSalt {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[repr(u64)]
pub enum RecordMetadataId {
    CreatedAt = 1,
}

impl Display for RecordMetadataId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CreatedAt => write!(f, "Created At"),
        }
    }
}

impl TryFrom<&Integer> for RecordMetadataId {
    type Error = ();

    fn try_from(value: &Integer) -> std::result::Result<Self, ()> {
        // Consider using the `num_enum` crate if this becomes cumbersome.
        let value: u64 = (*value).try_into().map_err(|_| ())?;
        Ok(match value {
            _ if value == Self::CreatedAt as u64 => Self::CreatedAt,
            _ => return Err(()),
        })
    }
}

impl TryFrom<&cbor::Value> for RecordMetadataId {
    type Error = ();

    fn try_from(value: &cbor::Value) -> std::result::Result<Self, ()> {
        let integer = value.as_integer().ok_or(())?;

        Self::try_from(&integer)
    }
}

pub enum RecordMetadataKey<'a> {
    Id(RecordMetadataId),
    Custom(cbor::HashableCborValueRef<'a>),
}

/// A CBOR map of metadata.
#[derive(Clone, Debug, Default, Deref, DerefMut, PartialEq, Serialize, Deserialize)]
pub struct RecordMetadata(pub cbor::Map);

impl RecordMetadata {
    pub fn get_created_at(&self) -> Option<DateTime<FixedOffset>> {
        self.get_date_time(RecordMetadataId::CreatedAt as u64)
    }

    pub fn insert_created_at<Tz: TimeZone>(
        &mut self,
        date_time: DateTime<Tz>,
    ) -> Option<cbor::Value> {
        self.insert_date_time(RecordMetadataId::CreatedAt as u64, date_time)
    }

    pub fn shift_remove_created_at(&mut self) -> Option<cbor::Value> {
        self.shift_remove(RecordMetadataId::CreatedAt as u64)
    }

    pub fn iter_with_semantic_keys<'a>(
        &'a self,
    ) -> impl Iterator<Item = (RecordMetadataKey<'a>, &'a cbor::Value)> {
        self.iter()
            .map(|(key, value)| match RecordMetadataId::try_from(&key.0) {
                Ok(id) => (RecordMetadataKey::Id(id), value),
                Err(()) => (
                    RecordMetadataKey::Custom(cbor::HashableCborValueRef(&key.0)),
                    value,
                ),
            })
    }
}

/// Generates date-times that are representable in the RFC 3339 format:
/// years 0000 through 9999 (in both UTC and the local offset), offsets with minute precision,
/// and no leap seconds.
#[cfg(feature = "proptest")]
fn arb_rfc3339_datetime() -> impl Strategy<Value = DateTime<FixedOffset>> {
    const MAX_OFFSET_MINUTES: i32 = 24 * 60 - 1;
    // Keep a day of margin on both ends, so that applying the offset does not leave the range.
    let timestamp_of = |year, month, day| {
        NaiveDate::from_ymd_opt(year, month, day)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp()
    };
    let min_timestamp = timestamp_of(0, 1, 2);
    let max_timestamp = timestamp_of(9999, 12, 31) - 1;

    (
        min_timestamp..=max_timestamp,
        0..1_000_000_000_u32,
        -MAX_OFFSET_MINUTES..=MAX_OFFSET_MINUTES,
    )
        .prop_map(|(timestamp, nanoseconds, offset_minutes)| {
            let offset = FixedOffset::east_opt(offset_minutes * 60).unwrap();
            DateTime::from_timestamp(timestamp, nanoseconds)
                .unwrap()
                .with_timezone(&offset)
        })
}

#[cfg(feature = "proptest")]
prop_compose! {
    fn arb_record_metadata()(
        created_at in proptest::option::of(arb_rfc3339_datetime()),
    ) -> RecordMetadata {
        let mut result = RecordMetadata::default();

        if let Some(created_at) = created_at {
            result.insert_created_at(created_at);
        }

        result
    }
}

#[cfg(feature = "proptest")]
impl Arbitrary for RecordMetadata {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
        arb_record_metadata().boxed()
    }
}

pub type RecordData = BytesOrAscii<Vec<u8>, 32>;

/// The serialized form of a [`Record`].
///
/// The data must remain the last item, serialized as a byte string of definite length, so that the
/// serialized record ends with the data. [`RecordSplitting::AtDataOffsets`] relies on that to locate
/// the data within the serialized record.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct RecordSerde<'a>(Cow<'a, RecordMetadata>, Cow<'a, RecordData>);

/// A record, loaded from its CBOR representation.
#[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Record {
    pub metadata: RecordMetadata,
    pub data: RecordData,
}

impl Serialize for Record {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        tag::Accepted::<_, TAG_RRR_RECORD>(RecordSerde::from(self)).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Record {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        tag::Accepted::<RecordSerde, TAG_RRR_RECORD>::deserialize(deserializer)
            .map(|tag::Accepted(segment)| segment.into())
    }
}

impl From<RecordSerde<'_>> for Record {
    fn from(value: RecordSerde) -> Self {
        Self {
            metadata: value.0.into_owned(),
            data: value.1.into_owned(),
        }
    }
}

impl From<Record> for RecordSerde<'static> {
    fn from(value: Record) -> Self {
        Self(Cow::Owned(value.metadata), Cow::Owned(value.data))
    }
}

impl<'a> From<&'a Record> for RecordSerde<'a> {
    fn from(value: &'a Record) -> Self {
        Self(Cow::Borrowed(&value.metadata), Cow::Borrowed(&value.data))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordReadVersionSuccessSegment {
    pub segment_bytes: usize,
    pub fragment_file_name: FragmentFileNameBytes,
    pub fragment_encryption_algorithm: Option<EncryptionAlgorithm>,
}

#[derive(Debug, Clone, Deref, DerefMut, PartialEq)]
pub struct RecordReadVersionSuccess {
    #[deref]
    #[deref_mut]
    pub record: Record,
    pub collision_index: CollisionIndex,
    pub segments: Vec<RecordReadVersionSuccessSegment>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordListVersionsItem {
    pub record_metadata: RecordMetadata,
    pub record_version: RecordVersion,
    pub collision_index: CollisionIndex,
    pub segments: Vec<RecordReadVersionSuccessSegment>,
}

// TODO: Consider replacing this or making it an alias of `FragmentReadSuccess`.
#[derive(Debug, Clone, PartialEq, Deref, DerefMut)]
pub struct RecordReadSegment {
    #[deref]
    #[deref_mut]
    pub segment: Segment,
    pub fragment_file_name: FragmentFileNameBytes,
    pub fragment_encryption_algorithm: Option<EncryptionAlgorithm>,
}

impl Record {
    #[instrument(level = Level::TRACE, err)]
    pub async fn read_segments<'a, L>(
        registry: &'a Registry<L>,
        hash_record_path: &'a (impl HashRecordPath + Debug),
        record_version: RecordVersion,
        collision_index: CollisionIndex,
    ) -> Result<impl Stream<Item = Result<Option<RecordReadSegment>>> + 'a>
    where
        L: FileLock,
    {
        let hashed_key = hash_record_path.hash_record_path(registry).await?;
        let record_parameters = RecordParameters {
            version: record_version,
            collision_index,
        };

        #[derive(Default)]
        struct StreamState {
            segment_index: u64,
            closed: bool,
        }

        let stream_state = StreamState::default();
        let stream =
            futures::stream::try_unfold(stream_state, move |mut stream_state: StreamState| {
                let hashed_key = hashed_key.clone();
                let record_parameters = record_parameters.clone();

                async move {
                    if stream_state.closed {
                        return Ok(None);
                    }

                    let fragment_key = FragmentKey {
                        hashed_record_key: hashed_key,
                        fragment_parameters: KdfUsageFragmentParameters {
                            record_parameters,
                            segment_index: stream_state.segment_index.into(),
                        },
                    };
                    let segment_result = Segment::read_fragment(registry, &fragment_key).await;
                    stream_state.segment_index += 1;
                    let fragment_read_success = match segment_result.map_err_not_found_to_none() {
                        Ok(Some(segment)) => segment,
                        Ok(None) => return Ok(Some((None, stream_state))),
                        Err(err) => return Err(err),
                    };
                    let result = RecordReadSegment {
                        segment: fragment_read_success.segment,
                        fragment_file_name: fragment_read_success.fragment_file_name,
                        fragment_encryption_algorithm: fragment_read_success.encryption_algorithm,
                    };

                    if result.segment.metadata.get_last()? {
                        stream_state.closed = true;
                    }

                    Ok(Some((Some(result), stream_state)))
                }
            });

        trace!("a stream of segments opened");

        Ok(stream)
    }

    /// Attempts to read a record with the specified record version and collision index.
    #[instrument(level = Level::TRACE, ret, err)]
    pub async fn read_version_with_collision_index<L>(
        registry: &Registry<L>,
        hash_record_path: &(impl HashRecordPath + Debug),
        record_version: RecordVersion,
        collision_index: CollisionIndex,
    ) -> Result<Option<RecordReadVersionSuccess>>
    where
        L: FileLock,
    {
        let mut data_buffer = Vec::<u8>::new();
        let mut segments = Vec::<RecordReadVersionSuccessSegment>::new();
        let stream =
            Self::read_segments(registry, hash_record_path, record_version, collision_index)
                .await?;

        pin_mut!(stream);

        while let Some(item) = stream.next().await {
            if let Some(segment) = item? {
                data_buffer.extend_from_slice(&segment.data);
                segments.push(RecordReadVersionSuccessSegment {
                    segment_bytes: segment.data.len(),
                    fragment_encryption_algorithm: segment.fragment_encryption_algorithm,
                    fragment_file_name: segment.fragment_file_name,
                })
            } else {
                // TODO: Better support for reading incomplete records.
                if segments.is_empty() {
                    return Ok(None);
                } else {
                    return Err(Error::IncompleteRecord {
                        missing_segment_index: segments.len() as u64,
                    });
                }
            }
        }

        let record = coset::cbor::from_reader::<Self, _>(Cursor::new(&data_buffer))
            .map_err(Error::CborDe)?;

        info!(collision_index = %*collision_index, "Record read successfully");

        Ok(Some(RecordReadVersionSuccess {
            record,
            collision_index,
            segments,
        }))
    }

    /// See [`Registry::load_record`].
    #[instrument(level = Level::TRACE, ret, err)]
    pub async fn read_version<L>(
        registry: &Registry<L>,
        hash_record_path: &(impl HashRecordPath + Debug),
        record_version: RecordVersion,
        options: LoadRecordOptions,
    ) -> Result<Option<RecordReadVersionSuccess>>
    where
        L: FileLock,
    {
        let hashed_key = hash_record_path.hash_record_path(registry).await?;
        let mut errors = Vec::<Error>::new();

        for collision_index in (0..=options.max_collision_resolution_attempts).map(CollisionIndex) {
            let record_result = Self::read_version_with_collision_index(
                registry,
                &hashed_key,
                record_version,
                collision_index,
            )
            .await;

            match record_result {
                Ok(Some(record)) => return Ok(Some(record)),
                Ok(None) | Err(Error::FileTagMismatch) => continue,
                Err(error) => {
                    errors.push(error);
                    continue;
                }
            };
        }

        if let Some(error) = errors.into_iter().next() {
            Err(error)
        } else {
            Ok(None)
        }
    }

    /// Returns the available record versions, sorted from least to most recent.
    #[instrument(level = Level::TRACE, ret, err)]
    pub async fn list_versions<L>(
        registry: &Registry<L>,
        hash_record_path: &(impl HashRecordPath + Debug),
        options: ListRecordVersionsOptions,
    ) -> Result<Vec<RecordListVersionsItem>>
    where
        L: FileLock,
    {
        let hashed_key = hash_record_path.hash_record_path(registry).await?;
        let mut versions = Vec::<RecordListVersionsItem>::new();

        'version_loop: loop {
            let version_lookahead_start = versions
                .last()
                .map(|item| RecordVersion(*item.record_version + 1))
                .unwrap_or(RecordVersion(0));

            'version_lookahead_loop: for version_lookahead in 0..=options.max_version_lookahead {
                let record_version = RecordVersion(version_lookahead_start.0 + version_lookahead);
                let record_success =
                    Self::read_version(registry, &hashed_key, record_version, options.into())
                        .await?;

                if let Some(record_success) = record_success {
                    versions.push(RecordListVersionsItem {
                        // TODO/FIXME: Currently reads the entire record, even though just the metadata would be sufficient.
                        record_metadata: record_success.record.metadata,
                        record_version,
                        collision_index: record_success.collision_index,
                        segments: record_success.segments,
                    });
                    continue 'version_loop;
                } else {
                    continue 'version_lookahead_loop;
                }
            }

            break;
        }

        Ok(versions)
    }

    /// Removes the fragments of the record with the specified record version, saved under any
    /// collision index up to `max_collision_resolution_attempts`.
    ///
    /// Only fragments that can be read with the record's key are removed, so fragments of other
    /// records whose names collide with this record's fragments are kept.
    /// Fails if any other file is found in place of one of this record's fragments.
    #[instrument(level = Level::TRACE, err)]
    pub(crate) async fn remove_version(
        registry: &Registry<WriteLock>,
        hash_record_path: &(impl HashRecordPath + Debug),
        record_version: RecordVersion,
        max_collision_resolution_attempts: u64,
    ) -> Result<()> {
        let hashed_key = hash_record_path.hash_record_path(registry).await?;

        for collision_index in (0..=max_collision_resolution_attempts).map(CollisionIndex) {
            let stream =
                Self::read_segments(registry, &hashed_key, record_version, collision_index).await?;

            pin_mut!(stream);

            // The stream ends after the last segment of the record.
            while let Some(item) = stream.next().await {
                let segment = match item {
                    Ok(Some(segment)) => segment,
                    // A missing segment ends the record.
                    Ok(None) => break,
                    // The file is a fragment of another record, unencrypted or encrypted with
                    // another key, respectively. Like readers, skip to the next collision index.
                    Err(Error::FileTagMismatch | Error::Cipher(_)) => break,
                    // Failed saves leave no fragments behind, so any other error means that the
                    // registry is damaged, or that the record could not be checked.
                    Err(error) => return Err(error),
                };
                let fragment_path = registry.get_fragment_path(&segment.fragment_file_name);

                tokio::fs::remove_file(&fragment_path).await?;
                debug!(
                    ?fragment_path,
                    "Removed a fragment of an overwritten record"
                );
            }
        }

        Ok(())
    }

    /// Computes the sizes of the segments that the serialized record, `serialized_record`, is split
    /// into, and checks that every segment fits into its fragment.
    fn segment_sizes(
        &self,
        serialized_record: &[u8],
        kdf_params: &RegistryConfigKdf,
        splitting: RecordSplitting,
        encryption: Option<&SegmentEncryption>,
    ) -> Result<Vec<usize>> {
        let invalid_splitting = |message: String| {
            Error::from(InvalidParameterError {
                label: "splitting",
                source: Box::new(GenericError::from(message)),
            })
        };
        let serialized_length = serialized_record.len();
        let segment_sizes = match splitting {
            RecordSplitting::AtDataOffsets(data_offsets) => {
                // This assumes that the serialized record ends with the data, see `RecordSerde`.
                // If it did not, the record would be split at wrong offsets, but it could still be
                // read, because the segments are joined back together before deserialization.
                debug_assert!(serialized_record.ends_with(&self.data));
                let data_start = serialized_length - self.data.len();

                if let Some((a, b)) = data_offsets.iter().tuple_windows().find(|(a, b)| a > b) {
                    return Err(invalid_splitting(format!(
                        "data offsets must be non-decreasing, but {a} is followed by {b}"
                    )));
                }

                if let Some(&last) = data_offsets.last()
                    && last > self.data.len()
                {
                    return Err(invalid_splitting(format!(
                        "data offset {last} exceeds the data length of {}",
                        self.data.len()
                    )));
                }

                iter::once(0)
                    .chain(data_offsets.iter().map(|offset| data_start + offset))
                    .chain(iter::once(serialized_length))
                    .tuple_windows()
                    .map(|(a, b)| b - a)
                    .collect::<Vec<_>>()
            }
            RecordSplitting::Fill => match encryption {
                None => vec![serialized_length],
                Some(SegmentEncryption {
                    padding_to_bytes, ..
                }) => {
                    let max_size = |last| -> Result<usize> {
                        match Segment::max_data_length(
                            kdf_params,
                            *padding_to_bytes,
                            last,
                            serialized_length,
                        )? {
                            Some(max_size @ 1..) => Ok(max_size),
                            Some(0) | None => Err(Error::SegmentTooLarge {
                                length: Segment::plaintext_length(kdf_params, 1, last)? as u64,
                                max_length: *padding_to_bytes,
                            }),
                        }
                    };
                    // The last segment has less space for data, because it is marked as the last.
                    let max_size_last = max_size(true)?;
                    let max_size_not_last = max_size(false)?;
                    let mut segment_sizes = Vec::new();
                    let mut remaining = serialized_length;

                    while remaining > max_size_last {
                        // Leave at least one byte for the last segment, so that it is never empty.
                        let segment_size = max_size_not_last.min(remaining - 1);
                        segment_sizes.push(segment_size);
                        remaining -= segment_size;
                    }

                    segment_sizes.push(remaining);
                    segment_sizes
                }
            },
        };

        // Check that the segments fit before anything is written or removed.
        if let Some(encryption) = encryption {
            let last_index = segment_sizes.len() - 1;

            for (index, &segment_size) in segment_sizes.iter().enumerate() {
                let length =
                    Segment::plaintext_length(kdf_params, segment_size, index == last_index)?;

                if length as u64 > encryption.padding_to_bytes {
                    return Err(Error::SegmentTooLarge {
                        length: length as u64,
                        max_length: encryption.padding_to_bytes,
                    });
                }
            }
        }

        Ok(segment_sizes)
    }

    /// See [`Registry::save_record`].
    #[instrument(level = Level::TRACE, ret, err)]
    pub async fn write_version(
        &self,
        registry: &Registry<WriteLock>,
        hash_record_path: &(impl HashRecordPath + Debug),
        record_version: RecordVersion,
        options: SaveRecordOptions<'_>,
    ) -> Result<CollisionIndex> {
        let SaveRecordOptions {
            signing_keys,
            encryption,
            splitting,
            max_collision_resolution_attempts,
            overwrite,
        } = options;
        let hashed_key = hash_record_path.hash_record_path(registry).await?;
        let mut data_buffer = Vec::<u8>::new();
        coset::cbor::into_writer(&self, &mut data_buffer).map_err(Error::CborSer)?;

        let segment_sizes =
            self.segment_sizes(&data_buffer, &registry.config.kdf, splitting, encryption)?;

        // Readers use the lowest collision index under which the record can be read, so the new
        // record would not be found if the previous one were left under a lower collision index.
        // The previous record's fragments would also be treated as file name collisions.
        if overwrite {
            Self::remove_version(
                registry,
                &hashed_key,
                record_version,
                max_collision_resolution_attempts,
            )
            .await?;
        }

        let open_options = {
            let mut open_options = OpenOptions::new();
            // Any overwritten record has been removed by now, and the collision check below ensures
            // that no fragment file exists, so an existing file must never be replaced.
            open_options.create_new(true);
            open_options.write(true);
            open_options.read(cfg!(debug_assertions));
            open_options
        };

        // Find a collision index such that no record fragment file names collide with existing
        // files.
        #[allow(clippy::never_loop)]
        let (collision_index, fragments) = 'collision_resolution_loop: loop {
            let mut fragments = Vec::with_capacity(segment_sizes.len());
            let mut fragment_paths = HashSet::with_capacity(segment_sizes.len());

            'next_collision_index: for collision_index in
                0..max_collision_resolution_attempts.checked_add(1).unwrap()
            {
                trace!(%collision_index, "Checking collisions");
                fragments.clear();
                fragment_paths.clear();

                let record_parameters = RecordParameters {
                    version: record_version,
                    collision_index: collision_index.into(),
                };

                for segment_index in 0..segment_sizes.len() {
                    let fragment_key = FragmentKey {
                        hashed_record_key: hashed_key.clone(),
                        fragment_parameters: KdfUsageFragmentParameters {
                            record_parameters: record_parameters.clone(),
                            segment_index: (segment_index as u64).into(),
                        },
                    };
                    let fragment_file_name =
                        fragment_key.derive_file_name(&registry.config.kdf).await?;
                    let fragment_path = registry.get_fragment_path(&fragment_file_name);
                    let collides_with_existing_fragment =
                        tokio::fs::try_exists(&fragment_path).await?;

                    trace!(
                        ?fragment_key,
                        ?fragment_file_name,
                        ?fragment_path,
                        ?collides_with_existing_fragment,
                        "Segment name collision check performed"
                    );

                    if collides_with_existing_fragment {
                        // TODO: Check whether the colliding file has the same fragment file tag?
                        continue 'next_collision_index;
                    }

                    // None of this record's fragments exist yet, so collisions between them have
                    // to be checked separately.
                    if !fragment_paths.insert(fragment_path.clone()) {
                        trace!(
                            ?fragment_path,
                            "Segments of the record collide with each other"
                        );
                        continue 'next_collision_index;
                    }

                    fragments.push((fragment_key, fragment_path));
                }

                break 'collision_resolution_loop (record_parameters.collision_index, fragments);
            }

            return Err(Error::CollisionResolutionFailed);
        };

        debug!(
            ?collision_index,
            "Collision index without any collisions found"
        );
        assert_eq!(fragments.len(), segment_sizes.len());

        let mut rest = data_buffer.as_slice();
        // The collision check ensured that none of these files existed, so they can all be
        // removed if writing the record fails.
        let mut created_fragment_paths = Vec::with_capacity(fragments.len());
        let write_result: Result<()> = async {
            for (segment_index, ((fragment_key, fragment_path), &segment_size)) in
                iter::zip(&fragments, &segment_sizes).enumerate()
            {
                let segment_data;
                (segment_data, rest) = rest.split_at(segment_size);
                let segment = Segment::new(
                    fragment_key.derive_file_tag(&registry.config.kdf).await?,
                    segment_data.into(),
                    segment_index == segment_sizes.len() - 1,
                );
                let fragment_file = open_options.open(fragment_path).await?;
                created_fragment_paths.push(fragment_path);
                let mut fragment_file_guard = fragment_file.lock_write().await?;

                segment
                    .write_fragment(
                        signing_keys,
                        &registry.config.kdf,
                        &mut fragment_file_guard,
                        fragment_key,
                        encryption,
                    )
                    .await?;

                // The fragment file is only opened with read access in debug builds,
                // see `open_options` above.
                if cfg!(debug_assertions) && tracing::enabled!(Level::TRACE) {
                    let mut buf = Vec::new();

                    fragment_file_guard.rewind().await?;
                    fragment_file_guard.read_to_end(&mut buf).await?;
                    trace!(
                        ?fragment_path,
                        fragment_bytes = %format_args!("{:02x}", buf.iter().format("")),
                        "Fragment written"
                    );
                }
            }

            Ok(())
        }
        .await;

        if let Err(error) = write_result {
            // Leave no incomplete record behind. Invalid fragments would make the record
            // impossible to overwrite, and would be treated as collisions by later saves.
            for fragment_path in created_fragment_paths {
                if let Err(remove_error) = tokio::fs::remove_file(fragment_path).await {
                    warn!(
                        ?fragment_path,
                        %remove_error,
                        "Failed to remove a fragment of a record that could not be written"
                    );
                }
            }

            return Err(error);
        }

        info!(?collision_index, "Record written successfully");

        Ok(collision_index)
    }
}

/// Data known when opening a record.
#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct RecordContext {
    pub key: RecordKey,
}

#[derive(Debug)]
pub struct RecordWithContext<'record> {
    // TODO: Zeroize, ZeroizeOnDrop
    pub record: Cow<'record, Record>,
    pub context: RecordContext,
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::crypto::encryption::EncryptionAlgorithm;
    use crate::crypto::kdf::KdfAlgorithm;

    fn kdf_params() -> RegistryConfigKdf {
        RegistryConfigKdf::builder()
            .with_algorithm(KdfAlgorithm::Hkdf(Default::default()))
            .build_with_random_root_salt(rand::rng())
            .unwrap()
    }

    #[test]
    fn segment_plaintext_length_does_not_depend_on_contents() {
        let kdf_params = kdf_params();
        let file_tag_length = kdf_params.get_file_tag_length_in_bytes() as usize;

        for data_length in [0, 1, 23, 24, 255, 256, 65_535, 65_536] {
            for last in [false, true] {
                for byte in [0x00, 0x7F, 0xFF] {
                    let file_tag = segment::FragmentFileTagBytes(BytesOrHexString(
                        vec![byte; file_tag_length].into(),
                    ));
                    let segment = Segment::new(file_tag, vec![byte; data_length], last);
                    let mut serialized = Vec::new();
                    coset::cbor::into_writer(&segment, &mut serialized).unwrap();

                    assert_eq!(
                        Segment::plaintext_length(&kdf_params, data_length, last).unwrap(),
                        serialized.len(),
                        "data_length = {data_length}, last = {last}, byte = {byte}"
                    );
                }
            }
        }
    }

    #[test]
    fn segment_max_data_length_is_the_largest_that_fits() {
        let kdf_params = kdf_params();

        for last in [false, true] {
            let plaintext_length = |data_length| {
                Segment::plaintext_length(&kdf_params, data_length, last).unwrap() as u64
            };
            let max_data_length = |max_plaintext_length, data_length_limit| {
                Segment::max_data_length(&kdf_params, max_plaintext_length, last, data_length_limit)
                    .unwrap()
            };
            let empty_length = plaintext_length(0);

            assert_eq!(max_data_length(empty_length - 1, usize::MAX), None);
            assert_eq!(max_data_length(empty_length, usize::MAX), Some(0));

            // Covers lengths at which the head of the data byte string grows, which leave some of
            // the space unused.
            for max_plaintext_length in (empty_length..400).chain(65_570..65_600) {
                let data_length = max_data_length(max_plaintext_length, usize::MAX).unwrap();

                assert!(plaintext_length(data_length) <= max_plaintext_length);
                assert!(plaintext_length(data_length + 1) > max_plaintext_length);
                assert_eq!(
                    max_data_length(max_plaintext_length, data_length),
                    Some(data_length)
                );
                assert_eq!(
                    max_data_length(max_plaintext_length, data_length / 2),
                    Some(data_length / 2)
                );
            }

            // The limit prevents allocating excessive amounts of memory.
            assert_eq!(max_data_length(u64::MAX, 1000), Some(1000));
        }
    }

    #[test]
    fn fill_splitting_uses_as_few_segments_as_possible() {
        let kdf_params = kdf_params();

        for padding_to_bytes in [64, 67, 100, 256, 300] {
            let encryption = SegmentEncryption {
                algorithm: EncryptionAlgorithm::Aes256GcmSiv,
                padding_to_bytes,
            };
            let max_size = |last| {
                Segment::max_data_length(&kdf_params, padding_to_bytes, last, usize::MAX)
                    .unwrap()
                    .unwrap()
            };

            // Covers every possible remainder, including those that would fit into a segment only
            // if it was not the last one.
            for data_length in 0..1000 {
                let record = Record {
                    metadata: Default::default(),
                    data: BytesOrAscii(vec![0xCC; data_length]),
                };
                let mut serialized = Vec::new();
                coset::cbor::into_writer(&record, &mut serialized).unwrap();
                let sizes = record
                    .segment_sizes(
                        &serialized,
                        &kdf_params,
                        RecordSplitting::Fill,
                        Some(&encryption),
                    )
                    .unwrap();
                let context = format!(
                    "padding_to_bytes = {padding_to_bytes}, data_length = {data_length}, \
                     sizes = {sizes:?}"
                );
                let (&last_size, other_sizes) = sizes.split_last().unwrap();
                let min_other_segments = serialized
                    .len()
                    .saturating_sub(max_size(true))
                    .div_ceil(max_size(false));

                assert_eq!(sizes.iter().sum::<usize>(), serialized.len(), "{context}");
                assert_eq!(other_sizes.len(), min_other_segments, "{context}");
                assert!((1..=max_size(true)).contains(&last_size), "{context}");

                if let Some((&second_to_last_size, filled_sizes)) = other_sizes.split_last() {
                    assert!(
                        (1..=max_size(false)).contains(&second_to_last_size),
                        "{context}"
                    );
                    assert!(
                        filled_sizes.iter().all(|&size| size == max_size(false)),
                        "{context}"
                    );
                }
            }
        }
    }

    #[test]
    fn fill_splitting_fails_if_padding_leaves_no_space() {
        let kdf_params = kdf_params();
        let encryption = SegmentEncryption {
            algorithm: EncryptionAlgorithm::Aes256GcmSiv,
            padding_to_bytes: 16,
        };
        let record = Record::default();
        let mut serialized = Vec::new();
        coset::cbor::into_writer(&record, &mut serialized).unwrap();
        let result = record.segment_sizes(
            &serialized,
            &kdf_params,
            RecordSplitting::Fill,
            Some(&encryption),
        );

        assert!(
            matches!(result, Err(Error::SegmentTooLarge { max_length: 16, .. })),
            "{result:?}"
        );
    }
}
