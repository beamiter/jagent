# Source-authoring integration

`jagent::research::author::{EditRequest, EditPlan}` is the shared, sans-IO
validation boundary used by the model-driven jsh research loop. It accepts
host-selected tracked UTF-8 files and exact campaign/revision/blob identities,
then returns messages/schema or validates complete chat-completion responses.
It does not perform network requests, write files, create commits or run code.
Debug formatting for `EditRequest` and `EditPlan` reports counts only.

The model returns a hypothesis and complete replacement contents for a subset
of supplied editable files. The host creates the real candidate commit and
submits it through the existing context-bound admission protocol. Truncation,
refusals, streamed chunks, tool calls, foreign bindings, duplicate/unlisted
edits and unchanged plans are rejected. A valid plan remains untrusted code,
not an approval.
An explicit provider error (`type: "error"` or a non-null `error`) takes
precedence over any choices in the same response.
An edit hypothesis needs at least one non-whitespace character under jsh's
whitespace rules.

Limits: at most eight input files, 64 KiB total input source, 128 KiB total
replacement source, 512 KiB encoded request, 256 KiB encoded plan and 1 MiB
encoded completion envelope. The envelope bound includes ignored reasoning
metadata. JSON Schema character limits are supplemented by Rust byte limits.
The 256 KiB embedded context limit applies to the compact JSON sent to the
model, including the original spellings of objective, budget, and score numbers.
Each selected path can contain at most 1,024 Unicode characters, matching jsh.
Selected blob IDs use the same SHA-1 or SHA-256 width as the frozen baseline.
Decoding a completion also requires its resulting selected file set to fit
64 KiB of decoded UTF-8, including the contents of unchanged files.

When preparing another round, jsh uses compact UTF-8 JSON and counts the
trailing newline against the 512 KiB input limit. If the context and files
alone exceed the limit, jsh marks older hypothesis text as omitted before
dropping optional trial records. It retains the incumbent's measured record.
jsh then keeps the newest feedback records that fit with their original
attempt indices. The required context and complete source files must fit
within the encoded limit. jsh reports `author_input_too_large` before reserving
an attempt when compaction cannot fit the handoff. The host checks the eventual
proposal's encoded size before creating a candidate commit.

Only already-supplied files can be edited: creation/deletion, arbitrary commands,
model-written evaluator metrics and native tool dispatch are deliberately absent.
A host must recheck live campaign state, Git blob identity, path permissions and
execution authorization before creating/evaluating a candidate. Fixed system
instructions and untrusted user-role observations do not constitute a sandbox.

The Research protocol workflow now selects the MSRV using explicit
`cargo +1.86.0`; merely installing it does not override rust-toolchain.toml.
No research workflow writes to repository branches or uses model credentials.
