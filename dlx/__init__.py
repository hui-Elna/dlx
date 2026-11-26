"""dlx — cross-ecosystem fetch and policy layer.

A pure-standard-library Python implementation of the design in
``dlx-design_v2.md``: chunked resumable fetches, a content-addressed cache with
cross-process single-flight, policy-based source selection, and a stable JSON
event stream for agents.

The frozen constraints that shape every module:

* three adapters only: ``http``, ``pip``, ``hf``
* three acceleration levers only: chunks, CAS cache + single-flight, policy
  source selection
* content-addressed cache with sha256; a hash mismatch never enters the cache
  and is never retried
* stable JSON events (9 required fields) and fixed exit codes
"""

from .version import VERSION, USER_AGENT

__all__ = ["VERSION", "USER_AGENT"]
