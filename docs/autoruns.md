# Autoruns

Registry startup identity now includes the 32-bit/64-bit registry view in the stable ID and exposes it as structured metadata. This prevents the machine-wide x64 and x86 Run/RunOnce entries with identical names from colliding. Local Windows Server 2022 x64 inventory evidence after the fix: 381 entries, zero duplicate stable IDs. Mutation remains absent.
