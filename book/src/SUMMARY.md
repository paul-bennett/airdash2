# Summary

[Introduction](introduction.md)

# Part I: Foundations & Modern RADIUS

- [1. Why Airdash?](part1/01-why-airdash.md)
- [2. A Crash Course in Modern RADIUS](part1/02-modern-radius.md)
- [3. Quickstart: Your First 15 Minutes](part1/03-quickstart.md)

# Part II: Core Proxying, Routing & Multiplexing

- [4. Listeners, Clients & Upstreams](part2/04-listeners-clients-upstreams.md)
- [5. Declarative Policy & Attribute Pipelines](part2/05-policy-and-attributes.md)
- [6. Concurrent Fan-Out Multiplexing & Load Balancing](part2/06-mux-and-load-balancing.md)

# Part III: Security, RadSec & Roaming Federations

- [7. Hardening & Blast-RADIUS Defence](part3/07-hardening-blast-radius.md)
- [8. RadSec, TLS 1.3 & RADIUS/1.1 (RFC 9765)](part3/08-radsec-and-radius11.md)
- [9. Roaming Federations (eduroam & OpenRoaming)](part3/09-roaming-federations.md)

# Part IV: Identity, Local Authentication & 802.1X EAP

- [10. Local Non-EAP Authentication](part4/10-local-non-eap-auth.md)
- [11. Pure-Haskell 802.1X EAP Termination](part4/11-local-eap-termination.md)
- [12. Directory & Database Backends](part4/12-directory-database-backends.md)

# Part V: Accounting, Sessions & Dynamic Authorization

- [13. Durable Accounting & Store-and-Forward](part5/13-durable-accounting-wal.md)
- [14. Sessions, CoA/Disconnect & Reverse CoA](part5/14-sessions-and-coa.md)

# Part VI: Production Operations, Scale & Migration

- [15. Dynamic Control Plane (Admin API & airdash-ctl)](part6/15-dynamic-control-plane.md)
- [16. Multi-Node Clustering & High Availability](part6/16-clustering-and-ha.md)
- [17. Observability & Troubleshooting](part6/17-observability.md)
- [18. Performance Engineering & Benchmarking](part6/18-performance-benchmarking.md)
- [19. Migrating from FreeRADIUS & radsecproxy](part6/19-migration-guide.md)

# Part VII: Extending Airdash in Haskell

- [20. Inside the Six-Package Workspace](part7/20-workspace-architecture.md)
- [21. Programmable Policies with RadiusM & PolicyExt](part7/21-extending-with-radiusm.md)

---

[Appendix A: Complete YAML Configuration Reference](appendices/appendix-a-yaml-reference.md)
[Appendix B: RFC & Standards Compliance Matrix](appendices/appendix-b-rfc-matrix.md)
[Appendix C: Wire-Level Debugging & Packet Capture Cheat Sheet](appendices/appendix-c-debugging-cheatsheet.md)
[Appendix D: Haskell, GHC & Cabal Essentials](appendices/appendix-d-haskell-essentials.md)
[Appendix E: Glossary](appendices/appendix-e-glossary.md)
