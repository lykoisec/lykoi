# SPDX-License-Identifier: AGPL-3.0-or-later
"""The ATT&CK techniques Lykoi's correlation rules read (ADR 0010).

A source that filters what it collects, as Wazuh does by alert level, still collects
alerts with these techniques: a single failed login means little alone, and is the
evidence of an incident together with the rest.
"""

BRUTE_FORCE = ("T1110",)
VALID_ACCOUNTS = ("T1078",)
ACCOUNT_MANIPULATION = ("T1098", "T1136")  # changing accounts or keys, creating accounts
CORRELATED_TECHNIQUES = (*BRUTE_FORCE, *VALID_ACCOUNTS, *ACCOUNT_MANIPULATION)
"""Techniques by ID; a sub-technique (T1110.001) belongs to its technique."""
