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

use crate::rstd::{convert::TryInto, fmt};

/// Explicit 8-byte big-endian tree key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key([u8; 8]);

impl Key {
	/// Minimum key (all zeros). Reserved as start sentinel.
	pub const MIN: Key = Key([0x00; 8]);
	/// Maximum key (all `0xFF`). Reserved as end sentinel.
	pub const MAX: Key = Key([0xFF; 8]);

	/// Construct from a `u64` ID using fixed-width big-endian encoding.
	pub fn from_id(id: u64) -> Self {
		Key(id.to_be_bytes())
	}

	/// Convert this key to its `u64` representation.
	pub fn to_id(self) -> u64 {
		u64::from_be_bytes(self.0)
	}

	/// Construct from an exact 8-byte slice.
	pub fn try_from_slice(bytes: &[u8]) -> Result<Self, KeyError> {
		let arr: [u8; 8] = bytes.try_into().map_err(|_| KeyError::InvalidLength(bytes.len()))?;
		Ok(Key(arr))
	}

	/// Borrow this key as bytes.
	pub fn as_bytes(&self) -> &[u8] {
		&self.0
	}
}

/// Errors produced while decoding keys from byte slices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
	/// Key bytes were not exactly 8 bytes long.
	InvalidLength(usize),
}

impl fmt::Debug for Key {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "Key({:#018x})", self.to_id())
	}
}

#[cfg(feature = "std")]
impl std::fmt::Display for KeyError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			KeyError::InvalidLength(length) => {
				write!(f, "invalid key length: expected 8 bytes, got {}", length)
			},
		}
	}
}

#[cfg(feature = "std")]
impl std::error::Error for KeyError {}
