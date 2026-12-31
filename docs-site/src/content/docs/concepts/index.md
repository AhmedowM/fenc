---
title: Concepts Overview
description: How fenc separates its cryptographic core from OS I/O and why it enforces post-quantum public keys.
---

# Concepts

- [Architecture](/concepts/architecture): how `fenc` keeps its C++23 cryptographic core independent of OS APIs and third-party headers.
- [Post-Quantum Security](/concepts/security): the public-key policy, memory zeroization rules, and fail-closed file handling.
