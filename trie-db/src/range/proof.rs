// Copyright 2026 Parity Technologies
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::{Key, KeyError};
use crate::{
	decode_compact, encode_compact,
	rstd::{fmt, vec::Vec, Error as StdError},
	CError, DBValue, Recorder, Trie, TrieDBBuilder, TrieError, TrieHash, TrieLayout,
};
use hash_db::{HashDB, HashDBRef, EMPTY_PREFIX};
use memory_db::{HashKey, MemoryDB};

type PartialDb<L> = MemoryDB<<L as TrieLayout>::Hash, HashKey<<L as TrieLayout>::Hash>, DBValue>;

/// Compact proof for the complete contents of an inclusive key range.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RangeProof {
	encoded_nodes: Vec<Vec<u8>>,
}

impl RangeProof {
	/// Start sentinel: alias for [`Key::MIN`].
	pub const START_SENTINEL: Key = Key::MIN;
	/// End sentinel: alias for [`Key::MAX`].
	pub const END_SENTINEL: Key = Key::MAX;

	/// Create a proof from compact-encoded trie nodes.
	pub fn new(encoded_nodes: Vec<Vec<u8>>) -> Self {
		Self { encoded_nodes }
	}

	/// Borrow compact-encoded trie nodes.
	pub fn encoded_nodes(&self) -> &[Vec<u8>] {
		&self.encoded_nodes
	}

	/// Mutably borrow compact-encoded trie nodes.
	pub fn encoded_nodes_mut(&mut self) -> &mut Vec<Vec<u8>> {
		&mut self.encoded_nodes
	}

	/// Verify proof authenticity and completeness for `[start, end]`.
	pub fn verify<L: TrieLayout>(
		&self,
		expected_root: &TrieHash<L>,
		start: Option<&Key>,
		end: Option<&Key>,
	) -> Result<Vec<(Key, Vec<u8>)>, Error<L>> {
		let (resolved_start, resolved_end) = resolve_bounds(start, end)?;

		let mut partial_db = PartialDb::<L>::default();
		let (reconstructed_root, used_nodes) =
			decode_compact::<L, _>(&mut partial_db, &self.encoded_nodes)
				.map_err(classify_verification_trie_error::<L>)?;
		if used_nodes != self.encoded_nodes.len() {
			return Err(Error::ExtraneousNodes {
				used: used_nodes,
				provided: self.encoded_nodes.len(),
			});
		}
		if &reconstructed_root != expected_root {
			return Err(Error::RootMismatch {
				expected: *expected_root,
				actual: reconstructed_root,
			});
		}

		let trie = TrieDBBuilder::<L>::new(&partial_db, &reconstructed_root).build();
		let mut iter = trie.iter().map_err(classify_verification_trie_error::<L>)?;
		iter.seek(resolved_start.as_bytes())
			.map_err(classify_verification_trie_error::<L>)?;

		let mut items = Vec::new();
		let mut previous_key: Option<Key> = None;
		loop {
			match iter.next() {
				Some(Ok((raw_key, value))) => {
					let key = Key::try_from_slice(&raw_key).map_err(Error::InvalidKey)?;
					if key > resolved_end {
						break;
					}
					if key < resolved_start || key > resolved_end {
						return Err(Error::KeyOutOfRange {
							key,
							start: resolved_start,
							end: resolved_end,
						});
					}
					if let Some(prev) = previous_key {
						if key == prev {
							return Err(Error::DuplicateKey(key));
						}
						if key < prev {
							return Err(Error::UnsortedKeys { previous: prev, current: key });
						}
					}
					previous_key = Some(key);
					items.push((key, value));
				},
				Some(Err(err)) => return Err(classify_verification_trie_error::<L>(err)),
				None => break,
			}
		}

		Ok(items)
	}
}

/// Generate a compact range proof for all keys in `[start, end]`.
pub fn generate_range_proof<L: TrieLayout>(
	db: &impl HashDBRef<L::Hash, DBValue>,
	root: &TrieHash<L>,
	start: Option<&Key>,
	end: Option<&Key>,
) -> Result<(Vec<(Key, Vec<u8>)>, RangeProof), Error<L>> {
	let (resolved_start, resolved_end) = resolve_bounds(start, end)?;

	let mut recorder = Recorder::<L>::new();
	let mut items = Vec::new();
	{
		let trie = TrieDBBuilder::<L>::new(db, root).with_recorder(&mut recorder).build();
		let mut iter = trie.iter().map_err(Error::Trie)?;
		iter.seek(resolved_start.as_bytes()).map_err(Error::Trie)?;

		loop {
			match iter.next() {
				Some(Ok((raw_key, value))) => {
					let key = Key::try_from_slice(&raw_key).map_err(Error::InvalidKey)?;
					if key > resolved_end {
						break;
					}
					items.push((key, value));
				},
				Some(Err(err)) => return Err(Error::Trie(err)),
				None => break,
			}
		}

		// Record lower-bound boundary path to make boundary completeness verifiable.
		let _ = trie.get(resolved_start.as_bytes()).map_err(Error::Trie)?;
	}

	let mut partial_db = PartialDb::<L>::default();
	for record in recorder.drain() {
		partial_db.insert(EMPTY_PREFIX, &record.data);
	}

	let partial_trie = TrieDBBuilder::<L>::new(&partial_db, root).build();
	let encoded_nodes = encode_compact::<L>(&partial_trie).map_err(Error::Trie)?;
	Ok((items, RangeProof::new(encoded_nodes)))
}

fn resolve_bounds<L: TrieLayout>(
	start: Option<&Key>,
	end: Option<&Key>,
) -> Result<(Key, Key), Error<L>> {
	let resolved_start = *start.unwrap_or(&Key::MIN);
	let resolved_end = *end.unwrap_or(&Key::MAX);
	if resolved_start > resolved_end {
		return Err(Error::InvalidRange { start: resolved_start, end: resolved_end });
	}
	Ok((resolved_start, resolved_end))
}

fn classify_verification_trie_error<L: TrieLayout>(
	err: Box<TrieError<TrieHash<L>, CError<L>>>,
) -> Error<L> {
	if matches!(&*err, TrieError::IncompleteDatabase(_)) {
		Error::IncompleteProof(err)
	} else {
		Error::Trie(err)
	}
}

/// Errors returned by range proof generation/verification.
pub enum Error<L: TrieLayout> {
	/// Invalid range where `start > end`.
	InvalidRange { start: Key, end: Key },
	/// Encountered a key that is not exactly 8 bytes.
	InvalidKey(KeyError),
	/// Root mismatch after compact decoding.
	RootMismatch { expected: TrieHash<L>, actual: TrieHash<L> },
	/// Compact proof carried unused trailing nodes.
	ExtraneousNodes { used: usize, provided: usize },
	/// Iterator surfaced an out-of-range key.
	KeyOutOfRange { key: Key, start: Key, end: Key },
	/// Iterator returned a duplicate key.
	DuplicateKey(Key),
	/// Iterator returned keys out of order.
	UnsortedKeys { previous: Key, current: Key },
	/// Partial trie is missing required nodes for the verified range.
	IncompleteProof(Box<TrieError<TrieHash<L>, CError<L>>>),
	/// Other trie/codec errors.
	Trie(Box<TrieError<TrieHash<L>, CError<L>>>),
}

#[cfg(feature = "std")]
impl<L: TrieLayout> fmt::Debug for Error<L>
where
	TrieHash<L>: fmt::Debug,
	CError<L>: fmt::Debug,
{
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Error::InvalidRange { start, end } => {
				f.debug_struct("InvalidRange").field("start", start).field("end", end).finish()
			},
			Error::InvalidKey(err) => f.debug_tuple("InvalidKey").field(err).finish(),
			Error::RootMismatch { expected, actual } => f
				.debug_struct("RootMismatch")
				.field("expected", expected)
				.field("actual", actual)
				.finish(),
			Error::ExtraneousNodes { used, provided } => f
				.debug_struct("ExtraneousNodes")
				.field("used", used)
				.field("provided", provided)
				.finish(),
			Error::KeyOutOfRange { key, start, end } => f
				.debug_struct("KeyOutOfRange")
				.field("key", key)
				.field("start", start)
				.field("end", end)
				.finish(),
			Error::DuplicateKey(key) => f.debug_tuple("DuplicateKey").field(key).finish(),
			Error::UnsortedKeys { previous, current } => f
				.debug_struct("UnsortedKeys")
				.field("previous", previous)
				.field("current", current)
				.finish(),
			Error::IncompleteProof(err) => f.debug_tuple("IncompleteProof").field(err).finish(),
			Error::Trie(err) => f.debug_tuple("Trie").field(err).finish(),
		}
	}
}

#[cfg(feature = "std")]
impl<L: TrieLayout> std::fmt::Display for Error<L>
where
	TrieHash<L>: std::fmt::Debug,
	CError<L>: StdError,
{
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Error::InvalidRange { start, end } => {
				write!(f, "invalid range: start {:?} is greater than end {:?}", start, end)
			},
			Error::InvalidKey(err) => write!(f, "invalid key in trie: {}", err),
			Error::RootMismatch { expected, actual } => {
				write!(f, "range proof root mismatch: expected {:?}, got {:?}", expected, actual)
			},
			Error::ExtraneousNodes { used, provided } => write!(
				f,
				"compact proof contains extraneous nodes: used {}, provided {}",
				used, provided
			),
			Error::KeyOutOfRange { key, start, end } => {
				write!(f, "proof returned key {:?} outside [{:?}, {:?}]", key, start, end)
			},
			Error::DuplicateKey(key) => write!(f, "proof returned duplicate key {:?}", key),
			Error::UnsortedKeys { previous, current } => {
				write!(f, "proof key order invalid: {:?} then {:?}", previous, current)
			},
			Error::IncompleteProof(err) => write!(f, "range proof is incomplete: {}", err),
			Error::Trie(err) => write!(f, "trie error: {}", err),
		}
	}
}

#[cfg(feature = "std")]
impl<L: TrieLayout> StdError for Error<L>
where
	TrieHash<L>: std::fmt::Debug,
	CError<L>: StdError + 'static,
{
	fn source(&self) -> Option<&(dyn StdError + 'static)> {
		None
	}
}
