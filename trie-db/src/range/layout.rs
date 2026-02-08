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

use crate::{rstd::marker::PhantomData, NodeCodec, TrieLayout};
use hash_db::Hasher;

/// Trie layout for explicit ordered keys.
///
/// This layout only configures trie behavior:
/// - extension nodes enabled
/// - empty values disabled
/// - values kept inline by default
///
/// Callers choose the hasher/codec pair.
pub struct ExplicitKeyLayout<H, C>(PhantomData<(H, C)>);

impl<H, C> TrieLayout for ExplicitKeyLayout<H, C>
where
	H: Hasher,
	C: NodeCodec<HashOut = H::Out>,
{
	const USE_EXTENSION: bool = true;
	const ALLOW_EMPTY: bool = false;
	const MAX_INLINE_VALUE: Option<u32> = None;
	type Hash = H;
	type Codec = C;
}
