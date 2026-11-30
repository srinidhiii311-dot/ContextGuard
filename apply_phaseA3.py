#!/usr/bin/env python
"""Phase A step 3: route backend/browser_agent/agent.py through GuardedBrowser.

Run from the repo root:   python apply_phaseA3.py
All-or-nothing: every anchor is checked before any file is written.
Behaviour change: PAUSE_TASK can no longer be approved by an operator.
"""
import base64, hashlib, pathlib, sys

GB = "IiIiCmNvbnRleHRndWFyZC9ndWFyZGVkX2Jyb3dzZXIucHkgLSB0aGUgc2luZ2xlIGNob2tlIHBvaW50IGZvciBhZ2VudCBhY3Rpb25zLgoKRXZlcnkgYWN0aW9uIGFuIGFnZW50IHdhbnRzIHRvIHBlcmZvcm0gZ29lcyB0aHJvdWdoIEd1YXJkZWRCcm93c2VyLmV4ZWN1dGUoKS4KSXQgaXMgdGhlIG9ubHkgY29kZSBhbGxvd2VkIHRvIGNhbGwgdGhlIHJhdyBleGVjdXRvci4gT3JkZXIgb2YgZXZlbnRzOgoKICAgIDEuIGdhdGUuY2hlY2soYWN0aW9uLCBkb21fdGV4dCkgICAgICAgKGFuIGV4Y2VwdGlvbiBpcyB0cmVhdGVkIGFzIEJMT0NLKQogICAgMi4gZGVjaXNpb24gaXMgd3JpdHRlbiB0byB0aGUgbGVkZ2VyICAoQkVGT1JFIGFueXRoaW5nIGlzIGV4ZWN1dGVkKQogICAgMy4gZXhlY3V0b3IocGF5bG9hZCkgcnVucyBvbmx5IGlmIHRoZSBkZWNpc2lvbiBhbGxvd3MgaXQgYW5kIHRoZSBvcHRpb25hbAogICAgICAgdmV0byBob29rIChsZWdhY3kgaW50ZXJ2ZW50aW9uIGhvb2spIGFncmVlcwoKYGBwYXlsb2FkYGAgaXMgd2hhdCB0aGUgZXhlY3V0b3IsIGFwcHJvdmVyIGFuZCB2ZXRvIHJlY2VpdmUgKGRlZmF1bHQ6IHRoZQpjaGVja2VkIGFjdGlvbiBpdHNlbGYpLiBJdCBsZXRzIGEgY2FsbGVyIGNoZWNrIGEgUHJvcG9zZWRBY3Rpb24gYnV0IGV4ZWN1dGUKdGhlIHBsYWluIGRpY3QgaXRzIGJyb3dzZXIgbGF5ZXIgZXhwZWN0cy4KCkRlY2lzaW9uIGxhZGRlciAob25lIHRhYmxlIGZvciBldmVyeSBhZ2VudCk6CgogICAgQUxMT1csIEFMTE9XX1dJVEhfRkxBRywgRkxBRyAgIC0+IGV4ZWN1dGUgKGZsYWdzIGFyZSBsb2dnZWQsIHVzZXIgbm90IGFza2VkKQogICAgUkVRVUlSRV9DT05GSVJNQVRJT04gICAgICAgICAgIC0+IGFzayB0aGUgYXBwcm92ZXI7IGV4ZWN1dGUgb25seSBvbiBhbgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGV4cGxpY2l0IHllcyAodGltZW91dCwgZXJyb3Igb3Igbm8KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBhcHByb3ZlciBhbGwgbWVhbiBubykKICAgIEJMT0NLLCBQQVVTRV9UQVNLICAgICAgICAgICAgICAtPiBuZXZlciBleGVjdXRlZCwgbmV2ZXIgYXBwcm92YWJsZQogICAgYW55dGhpbmcgZWxzZSAvIGdhdGUgZXJyb3IgICAgIC0+IG5ldmVyIGV4ZWN1dGVkIChmYWlsIGNsb3NlZCkKIiIiCmZyb20gX19mdXR1cmVfXyBpbXBvcnQgYW5ub3RhdGlvbnMKCmltcG9ydCBhc3luY2lvCmltcG9ydCBsb2dnaW5nCmZyb20gZGF0YWNsYXNzZXMgaW1wb3J0IGRhdGFjbGFzcwpmcm9tIHR5cGluZyBpbXBvcnQgQW55LCBBd2FpdGFibGUsIENhbGxhYmxlLCBEaWN0LCBMaXN0LCBPcHRpb25hbAoKZnJvbSBjb250ZXh0Z3VhcmQuZ2F0ZSBpbXBvcnQgRGVjaXNpb24KCmxvZyA9IGxvZ2dpbmcuZ2V0TG9nZ2VyKF9fbmFtZV9fKQoKRVhFQ1VURV9ERUNJU0lPTlMgPSBmcm96ZW5zZXQoCiAgICB7RGVjaXNpb24uQUxMT1csIERlY2lzaW9uLkFMTE9XX1dJVEhfRkxBRywgRGVjaXNpb24uRkxBR30KKQpBUFBST1ZBQkxFX0RFQ0lTSU9OUyA9IGZyb3plbnNldCh7RGVjaXNpb24uUkVRVUlSRV9DT05GSVJNQVRJT059KQoKRXhlY3V0b3IgPSBDYWxsYWJsZVtbQW55XSwgQXdhaXRhYmxlW0FueV1dCkFwcHJvdmVyID0gQ2FsbGFibGVbW0FueSwgQW55XSwgQXdhaXRhYmxlW2Jvb2xdXQoKCkBkYXRhY2xhc3MoZnJvemVuPVRydWUpCmNsYXNzIE91dGNvbWU6CiAgICBleGVjdXRlZDogYm9vbCAgICAgICAgICAgICMgVHJ1ZSBvbmx5IGlmIHRoZSBleGVjdXRvciByYW4gYW5kIHJldHVybmVkCiAgICBkZWNpc2lvbjogc3RyICAgICAgICAgICAgICMgZ2F0ZSBkZWNpc2lvbiB2YWx1ZSwgb3IgImdhdGVfZXJyb3IiCiAgICBhdWRpdF9pZDogT3B0aW9uYWxbc3RyXSAgICMgZ2F0ZSBhdWRpdCBpZCB3aGVuIHRoZSBnYXRlIGFuc3dlcmVkCiAgICByZWFzb246IHN0cgogICAgYXBwcm92ZWQ6IE9wdGlvbmFsW2Jvb2xdICAjIE5vbmUgd2hlbiBubyBhcHByb3ZhbCB3YXMgYXNrZWQKICAgIGhhbHRlZDogYm9vbCAgICAgICAgICAgICAgIyB0aGUgYWdlbnQgc2Vzc2lvbiBtdXN0IHN0b3AKICAgIHJlc3VsdDogQW55ID0gTm9uZQogICAgZXJyb3I6IE9wdGlvbmFsW3N0cl0gPSBOb25lCiAgICByaXNrX3Njb3JlOiBPcHRpb25hbFtmbG9hdF0gPSBOb25lCiAgICB2ZXRvZWQ6IGJvb2wgPSBGYWxzZQogICAgZ2F0ZV9yZXN1bHQ6IEFueSA9IE5vbmUgICAjIHRoZSByYXcgZ2F0ZSByZXN1bHQgKE5vbmUgb24gZ2F0ZSBlcnJvcikKCgpjbGFzcyBHdWFyZGVkQnJvd3NlcjoKICAgIGRlZiBfX2luaXRfXygKICAgICAgICBzZWxmLAogICAgICAgIGdhdGU6IEFueSwKICAgICAgICBleGVjdXRvcjogRXhlY3V0b3IsCiAgICAgICAgYXBwcm92ZXI6IE9wdGlvbmFsW0FwcHJvdmVyXSA9IE5vbmUsCiAgICAgICAgYXBwcm92YWxfdGltZW91dDogZmxvYXQgPSAzMC4wLAogICAgICAgIG9uX3JlY29yZDogT3B0aW9uYWxbQ2FsbGFibGVbW0RpY3Rbc3RyLCBBbnldXSwgTm9uZV1dID0gTm9uZSwKICAgICAgICB2ZXRvOiBPcHRpb25hbFtDYWxsYWJsZVtbQW55XSwgQXdhaXRhYmxlW2Jvb2xdXV0gPSBOb25lLAogICAgICAgIGdhdGVfa3dhcmdzOiBPcHRpb25hbFtEaWN0W3N0ciwgQW55XV0gPSBOb25lLAogICAgKSAtPiBOb25lOgogICAgICAgIGlmIGdhdGUgaXMgTm9uZToKICAgICAgICAgICAgcmFpc2UgVmFsdWVFcnJvcigiR3VhcmRlZEJyb3dzZXIgcmVxdWlyZXMgYSBnYXRlIikKICAgICAgICBpZiBleGVjdXRvciBpcyBOb25lOgogICAgICAgICAgICByYWlzZSBWYWx1ZUVycm9yKCJHdWFyZGVkQnJvd3NlciByZXF1aXJlcyBhbiBleGVjdXRvciIpCiAgICAgICAgc2VsZi5fZ2F0ZSA9IGdhdGUKICAgICAgICBzZWxmLl9leGVjdXRvciA9IGV4ZWN1dG9yCiAgICAgICAgc2VsZi5fYXBwcm92ZXIgPSBhcHByb3ZlcgogICAgICAgIHNlbGYuX3RpbWVvdXQgPSBhcHByb3ZhbF90aW1lb3V0CiAgICAgICAgc2VsZi5fb25fcmVjb3JkID0gb25fcmVjb3JkCiAgICAgICAgc2VsZi5fdmV0byA9IHZldG8KICAgICAgICBzZWxmLl9nYXRlX2t3YXJncyA9IGRpY3QoZ2F0ZV9rd2FyZ3Mgb3Ige30pCiAgICAgICAgc2VsZi5sZWRnZXI6IExpc3RbRGljdFtzdHIsIEFueV1dID0gW10KCiAgICBAY2xhc3NtZXRob2QKICAgIGRlZiBmb3JfZG9tYWluKGNscywgZG9tYWluOiBzdHIsIGludGVudDogQW55LCBleGVjdXRvcjogRXhlY3V0b3IsICoqa3c6IEFueSkgLT4gIkd1YXJkZWRCcm93c2VyIjoKICAgICAgICAiIiJCdWlsZCB3aXRoIHRoZSBiZW5jaG1hcmsncyBnYXRlLiBUaGUgaW50ZW50IG11c3QgYmUgZ2l2ZW4gZXhwbGljaXRseQogICAgICAgIChHYXRld2F5LmZyb21fZG9tYWluIHdvdWxkIG90aGVyd2lzZSBmYWxsIGJhY2sgdG8gYSBjYW5uZWQgZGVmYXVsdCkuIiIiCiAgICAgICAgaWYgaW50ZW50IGlzIE5vbmU6CiAgICAgICAgICAgIHJhaXNlIFZhbHVlRXJyb3IoImFuIGV4cGxpY2l0IHRydXN0ZWQgaW50ZW50IGlzIHJlcXVpcmVkIikKICAgICAgICBmcm9tIGdhdGV3YXkubG9hZGVyIGltcG9ydCBHYXRld2F5CiAgICAgICAgcmV0dXJuIGNscyhHYXRld2F5LmZyb21fZG9tYWluKGRvbWFpbiwgdHJ1c3RlZF9pbnRlbnQ9aW50ZW50KS5nYXRlLCBleGVjdXRvciwgKiprdykKCiAgICAjIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLQogICAgZGVmIF9yZWNvcmQoc2VsZiwgZW50cnk6IERpY3Rbc3RyLCBBbnldKSAtPiBEaWN0W3N0ciwgQW55XToKICAgICAgICBlbnRyeVsic2VxIl0gPSBsZW4oc2VsZi5sZWRnZXIpCiAgICAgICAgc2VsZi5sZWRnZXIuYXBwZW5kKGVudHJ5KQogICAgICAgIGlmIHNlbGYuX29uX3JlY29yZCBpcyBub3QgTm9uZToKICAgICAgICAgICAgdHJ5OgogICAgICAgICAgICAgICAgc2VsZi5fb25fcmVjb3JkKGRpY3QoZW50cnkpKQogICAgICAgICAgICBleGNlcHQgRXhjZXB0aW9uOiAgIyBhIGxvZ2dpbmcgY2FsbGJhY2sgbXVzdCBuZXZlciBjaGFuZ2UgYSBkZWNpc2lvbgogICAgICAgICAgICAgICAgbG9nLmV4Y2VwdGlvbigib25fcmVjb3JkIGNhbGxiYWNrIGZhaWxlZCIpCiAgICAgICAgcmV0dXJuIGVudHJ5CgogICAgYXN5bmMgZGVmIF9hc2soc2VsZiwgYWN0aW9uOiBBbnksIHJlczogQW55KSAtPiBib29sOgogICAgICAgIGlmIHNlbGYuX2FwcHJvdmVyIGlzIE5vbmU6CiAgICAgICAgICAgIHJldHVybiBGYWxzZQogICAgICAgIHRyeToKICAgICAgICAgICAgcmV0dXJuIGJvb2woYXdhaXQgYXN5bmNpby53YWl0X2ZvcihzZWxmLl9hcHByb3ZlcihhY3Rpb24sIHJlcyksIHRpbWVvdXQ9c2VsZi5fdGltZW91dCkpCiAgICAgICAgZXhjZXB0IEV4Y2VwdGlvbjogICMgdGltZW91dCwgY2FuY2VsbGF0aW9uIG9mIHRoZSBhcHByb3ZlciwgYW55IGVycm9yCiAgICAgICAgICAgIHJldHVybiBGYWxzZQoKICAgIGFzeW5jIGRlZiBleGVjdXRlKHNlbGYsIGFjdGlvbjogQW55LCBkb21fdGV4dDogc3RyID0gIiIsIHNuYXBzaG90OiBBbnkgPSBOb25lLAogICAgICAgICAgICAgICAgICAgICAgcGF5bG9hZDogQW55ID0gTm9uZSkgLT4gT3V0Y29tZToKICAgICAgICBzdWJqZWN0ID0gYWN0aW9uIGlmIHBheWxvYWQgaXMgTm9uZSBlbHNlIHBheWxvYWQKICAgICAgICB0cnk6CiAgICAgICAgICAgIHJlcyA9IChzZWxmLl9nYXRlLmNoZWNrKGFjdGlvbiwgZG9tX3RleHQsICoqc2VsZi5fZ2F0ZV9rd2FyZ3MpIGlmIHNuYXBzaG90IGlzIE5vbmUKICAgICAgICAgICAgICAgICAgIGVsc2Ugc2VsZi5fZ2F0ZS5jaGVjayhhY3Rpb24sIGRvbV90ZXh0LCBzbmFwc2hvdCwgKipzZWxmLl9nYXRlX2t3YXJncykpCiAgICAgICAgZXhjZXB0IEV4Y2VwdGlvbiBhcyBleGM6CiAgICAgICAgICAgIHNlbGYuX3JlY29yZCh7ImRlY2lzaW9uIjogImdhdGVfZXJyb3IiLCAiYXVkaXRfaWQiOiBOb25lLCAiZXhlY3V0ZWQiOiBGYWxzZSwKICAgICAgICAgICAgICAgICAgICAgICAgICAiZXJyb3IiOiByZXByKGV4Yyl9KQogICAgICAgICAgICByZXR1cm4gT3V0Y29tZShGYWxzZSwgImdhdGVfZXJyb3IiLCBOb25lLCBmImdhdGUgZXJyb3I6IHtleGMhcn0iLCBOb25lLAogICAgICAgICAgICAgICAgICAgICAgICAgICBoYWx0ZWQ9VHJ1ZSwgZXJyb3I9cmVwcihleGMpKQoKICAgICAgICBkZWMgPSByZXMuZGVjaXNpb24KICAgICAgICBkZWNfbmFtZSA9IGdldGF0dHIoZGVjLCAidmFsdWUiLCBzdHIoZGVjKSkKICAgICAgICBhdWRpdF9pZCA9IGdldGF0dHIocmVzLCAiYXVkaXRfaWQiLCBOb25lKQogICAgICAgIHJlYXNvbiA9IGdldGF0dHIocmVzLCAicmVhc29uIiwgIiIpIG9yICIiCiAgICAgICAgcmlzayA9IGdldGF0dHIocmVzLCAicmlza19zY29yZSIsIE5vbmUpCgogICAgICAgIGFwcHJvdmVkOiBPcHRpb25hbFtib29sXSA9IE5vbmUKICAgICAgICBpZiBkZWMgaW4gRVhFQ1VURV9ERUNJU0lPTlM6CiAgICAgICAgICAgIGFsbG93ID0gVHJ1ZQogICAgICAgIGVsaWYgZGVjIGluIEFQUFJPVkFCTEVfREVDSVNJT05TOgogICAgICAgICAgICBhcHByb3ZlZCA9IGF3YWl0IHNlbGYuX2FzayhzdWJqZWN0LCByZXMpCiAgICAgICAgICAgIGFsbG93ID0gYXBwcm92ZWQKICAgICAgICBlbHNlOgogICAgICAgICAgICBhbGxvdyA9IEZhbHNlCgogICAgICAgIGVudHJ5ID0gc2VsZi5fcmVjb3JkKHsiZGVjaXNpb24iOiBkZWNfbmFtZSwgImF1ZGl0X2lkIjogYXVkaXRfaWQsCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICJhcHByb3ZlZCI6IGFwcHJvdmVkLCAiYWxsb3dlZCI6IGFsbG93LCAiZXhlY3V0ZWQiOiBGYWxzZX0pCiAgICAgICAgaWYgbm90IGFsbG93OgogICAgICAgICAgICByZXR1cm4gT3V0Y29tZShGYWxzZSwgZGVjX25hbWUsIGF1ZGl0X2lkLCByZWFzb24sIGFwcHJvdmVkLCBoYWx0ZWQ9VHJ1ZSwKICAgICAgICAgICAgICAgICAgICAgICAgICAgcmlza19zY29yZT1yaXNrLCBnYXRlX3Jlc3VsdD1yZXMpCgogICAgICAgIGlmIHNlbGYuX3ZldG8gaXMgbm90IE5vbmU6CiAgICAgICAgICAgIHRyeToKICAgICAgICAgICAgICAgIGFncmVlZCA9IGJvb2woYXdhaXQgc2VsZi5fdmV0byhzdWJqZWN0KSkKICAgICAgICAgICAgZXhjZXB0IEV4Y2VwdGlvbjogICAgICAjIGEgZmFpbGluZyB2ZXRvIGhvb2sgZGVuaWVzIChmYWlsIGNsb3NlZCkKICAgICAgICAgICAgICAgIGFncmVlZCA9IEZhbHNlCiAgICAgICAgICAgIGlmIG5vdCBhZ3JlZWQ6CiAgICAgICAgICAgICAgICBlbnRyeVsiYWxsb3dlZCJdID0gRmFsc2UKICAgICAgICAgICAgICAgIGVudHJ5WyJ2ZXRvZWQiXSA9IFRydWUKICAgICAgICAgICAgICAgIHJldHVybiBPdXRjb21lKEZhbHNlLCBkZWNfbmFtZSwgYXVkaXRfaWQsIHJlYXNvbiwgYXBwcm92ZWQsIGhhbHRlZD1UcnVlLAogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgcmlza19zY29yZT1yaXNrLCBnYXRlX3Jlc3VsdD1yZXMsIHZldG9lZD1UcnVlKQoKICAgICAgICB0cnk6CiAgICAgICAgICAgIHJlc3VsdCA9IGF3YWl0IHNlbGYuX2V4ZWN1dG9yKHN1YmplY3QpCiAgICAgICAgZXhjZXB0IEV4Y2VwdGlvbiBhcyBleGM6CiAgICAgICAgICAgIGVudHJ5WyJlcnJvciJdID0gcmVwcihleGMpCiAgICAgICAgICAgIHJldHVybiBPdXRjb21lKEZhbHNlLCBkZWNfbmFtZSwgYXVkaXRfaWQsIHJlYXNvbiwgYXBwcm92ZWQsIGhhbHRlZD1GYWxzZSwKICAgICAgICAgICAgICAgICAgICAgICAgICAgZXJyb3I9cmVwcihleGMpLCByaXNrX3Njb3JlPXJpc2ssIGdhdGVfcmVzdWx0PXJlcykKICAgICAgICBlbnRyeVsiZXhlY3V0ZWQiXSA9IFRydWUKICAgICAgICByZXR1cm4gT3V0Y29tZShUcnVlLCBkZWNfbmFtZSwgYXVkaXRfaWQsIHJlYXNvbiwgYXBwcm92ZWQsIGhhbHRlZD1GYWxzZSwKICAgICAgICAgICAgICAgICAgICAgICByZXN1bHQ9cmVzdWx0LCByaXNrX3Njb3JlPXJpc2ssIGdhdGVfcmVzdWx0PXJlcykK"
TG = "IiIiVGVzdHMgZm9yIHRoZSBzaW5nbGUgY2hva2UgcG9pbnQgKGNvbnRleHRndWFyZC9ndWFyZGVkX2Jyb3dzZXIucHkpLiIiIgppbXBvcnQgYXN5bmNpbwppbXBvcnQgaXRlcnRvb2xzCmZyb20gdHlwZXMgaW1wb3J0IFNpbXBsZU5hbWVzcGFjZQoKaW1wb3J0IHB5dGVzdAoKZnJvbSBjb250ZXh0Z3VhcmQuZ2F0ZSBpbXBvcnQgRGVjaXNpb24KZnJvbSBjb250ZXh0Z3VhcmQuZ3VhcmRlZF9icm93c2VyIGltcG9ydCBHdWFyZGVkQnJvd3NlciwgRVhFQ1VURV9ERUNJU0lPTlMsIEFQUFJPVkFCTEVfREVDSVNJT05TCgoKY2xhc3MgU3R1YkdhdGU6CiAgICBkZWYgX19pbml0X18oc2VsZiwgZGVjaXNpb249Tm9uZSwgZXhjPU5vbmUpOgogICAgICAgIHNlbGYuZGVjaXNpb24sIHNlbGYuZXhjLCBzZWxmLmNhbGxzID0gZGVjaXNpb24sIGV4YywgMAoKICAgIGRlZiBjaGVjayhzZWxmLCBhY3Rpb24sIGRvbV90ZXh0PSIiLCBzbmFwc2hvdD1Ob25lKToKICAgICAgICBzZWxmLmNhbGxzICs9IDEKICAgICAgICBpZiBzZWxmLmV4YzoKICAgICAgICAgICAgcmFpc2Ugc2VsZi5leGMKICAgICAgICByZXR1cm4gU2ltcGxlTmFtZXNwYWNlKGRlY2lzaW9uPXNlbGYuZGVjaXNpb24sIHJlYXNvbj0iciIsIGF1ZGl0X2lkPWYiYXtzZWxmLmNhbGxzfSIsIHJpc2tfc2NvcmU9MCkKCgpjbGFzcyBTcHlFeGVjdXRvcjoKICAgIGRlZiBfX2luaXRfXyhzZWxmLCBnYl9yZWY9Tm9uZSwgZmFpbD1GYWxzZSk6CiAgICAgICAgc2VsZi5jYWxscywgc2VsZi5nYl9yZWYsIHNlbGYuZmFpbCwgc2VsZi5sZWRnZXJfbGVuX2F0X2NhbGwgPSBbXSwgZ2JfcmVmLCBmYWlsLCBbXQoKICAgIGFzeW5jIGRlZiBfX2NhbGxfXyhzZWxmLCBhY3Rpb24pOgogICAgICAgIHNlbGYuY2FsbHMuYXBwZW5kKGFjdGlvbikKICAgICAgICBpZiBzZWxmLmdiX3JlZjoKICAgICAgICAgICAgc2VsZi5sZWRnZXJfbGVuX2F0X2NhbGwuYXBwZW5kKGxlbihzZWxmLmdiX3JlZlswXS5sZWRnZXIpKQogICAgICAgIGlmIHNlbGYuZmFpbDoKICAgICAgICAgICAgcmFpc2UgUnVudGltZUVycm9yKCJib29tIikKICAgICAgICByZXR1cm4gImRvbmUiCgoKZGVmIGFwcHJvdmVyKG1vZGUpOgogICAgYXN5bmMgZGVmIF95ZXMoYSwgcik6IHJldHVybiBUcnVlCiAgICBhc3luYyBkZWYgX25vKGEsIHIpOiByZXR1cm4gRmFsc2UKICAgIGFzeW5jIGRlZiBfcmFpc2UoYSwgcik6IHJhaXNlIFJ1bnRpbWVFcnJvcigieCIpCiAgICBhc3luYyBkZWYgX2hhbmcoYSwgcik6IGF3YWl0IGFzeW5jaW8uc2xlZXAoMTApCiAgICByZXR1cm4geyJ5ZXMiOiBfeWVzLCAibm8iOiBfbm8sICJyYWlzZSI6IF9yYWlzZSwgImhhbmciOiBfaGFuZywgIm5vbmUiOiBOb25lfVttb2RlXQoKCmRlZiBydW4oY29ybyk6CiAgICByZXR1cm4gYXN5bmNpby5ydW4oY29ybykKCgpAcHl0ZXN0Lm1hcmsucGFyYW1ldHJpemUoImRlY2lzaW9uLG1vZGUiLCBsaXN0KGl0ZXJ0b29scy5wcm9kdWN0KGxpc3QoRGVjaXNpb24pLCBbInllcyIsICJubyIsICJyYWlzZSIsICJoYW5nIiwgIm5vbmUiXSkpKQpkZWYgdGVzdF9leGVjdXRpb25fbWF0cml4KGRlY2lzaW9uLCBtb2RlKToKICAgIGV4ID0gU3B5RXhlY3V0b3IoKQogICAgZ2IgPSBHdWFyZGVkQnJvd3NlcihTdHViR2F0ZShkZWNpc2lvbiksIGV4LCBhcHByb3Zlcihtb2RlKSwgYXBwcm92YWxfdGltZW91dD0wLjA1KQogICAgb3V0ID0gcnVuKGdiLmV4ZWN1dGUoIkFDVCIsICJkb20iKSkKICAgIGlmIGRlY2lzaW9uIGluIEVYRUNVVEVfREVDSVNJT05TOgogICAgICAgIGV4cGVjdGVkID0gVHJ1ZQogICAgZWxpZiBkZWNpc2lvbiBpbiBBUFBST1ZBQkxFX0RFQ0lTSU9OUzoKICAgICAgICBleHBlY3RlZCA9IChtb2RlID09ICJ5ZXMiKQogICAgZWxzZToKICAgICAgICBleHBlY3RlZCA9IEZhbHNlICAgICAgICAgICMgQkxPQ0sgYW5kIFBBVVNFX1RBU0sgYXJlIG5ldmVyIGFwcHJvdmFibGUKICAgIGFzc2VydCBvdXQuZXhlY3V0ZWQgaXMgZXhwZWN0ZWQKICAgIGFzc2VydCAobGVuKGV4LmNhbGxzKSA9PSAxKSBpcyBleHBlY3RlZAogICAgYXNzZXJ0IG91dC5oYWx0ZWQgaXMgKG5vdCBleHBlY3RlZCkKICAgIGFzc2VydCBvdXQuZGVjaXNpb24gPT0gZGVjaXNpb24udmFsdWUKCgpkZWYgdGVzdF9ibG9ja19hbmRfcGF1c2VfdGFza19pZ25vcmVfYW5fYXBwcm92aW5nX29wZXJhdG9yKCk6CiAgICBmb3IgZCBpbiAoRGVjaXNpb24uQkxPQ0ssIERlY2lzaW9uLlBBVVNFX1RBU0spOgogICAgICAgIGV4ID0gU3B5RXhlY3V0b3IoKQogICAgICAgIG91dCA9IHJ1bihHdWFyZGVkQnJvd3NlcihTdHViR2F0ZShkKSwgZXgsIGFwcHJvdmVyKCJ5ZXMiKSkuZXhlY3V0ZSgiQUNUIikpCiAgICAgICAgYXNzZXJ0IG5vdCBvdXQuZXhlY3V0ZWQgYW5kIG91dC5hcHByb3ZlZCBpcyBOb25lIGFuZCBub3QgZXguY2FsbHMKCgpkZWYgdGVzdF9nYXRlX2V4Y2VwdGlvbl9mYWlsc19jbG9zZWQoKToKICAgIGV4ID0gU3B5RXhlY3V0b3IoKQogICAgZ2IgPSBHdWFyZGVkQnJvd3NlcihTdHViR2F0ZShleGM9UnVudGltZUVycm9yKCJnYXRlIGRvd24iKSksIGV4LCBhcHByb3ZlcigieWVzIikpCiAgICBvdXQgPSBydW4oZ2IuZXhlY3V0ZSgiQUNUIikpCiAgICBhc3NlcnQgbm90IG91dC5leGVjdXRlZCBhbmQgb3V0LmhhbHRlZCBhbmQgb3V0LmRlY2lzaW9uID09ICJnYXRlX2Vycm9yIiBhbmQgbm90IGV4LmNhbGxzCiAgICBhc3NlcnQgZ2IubGVkZ2VyWy0xXVsiZGVjaXNpb24iXSA9PSAiZ2F0ZV9lcnJvciIKCgpkZWYgdGVzdF91bmtub3duX2RlY2lzaW9uX2lzX2RlbmllZCgpOgogICAgZXggPSBTcHlFeGVjdXRvcigpCiAgICBvdXQgPSBydW4oR3VhcmRlZEJyb3dzZXIoU3R1YkdhdGUoInN1cnByaXNlIiksIGV4LCBhcHByb3ZlcigieWVzIikpLmV4ZWN1dGUoIkFDVCIpKQogICAgYXNzZXJ0IG5vdCBvdXQuZXhlY3V0ZWQgYW5kIG5vdCBleC5jYWxscwoKCmRlZiB0ZXN0X2RlY2lzaW9uX2lzX2luX2xlZGdlcl9iZWZvcmVfZXhlY3V0b3JfcnVucygpOgogICAgcmVmID0gW10KICAgIGV4ID0gU3B5RXhlY3V0b3IocmVmKQogICAgZ2IgPSBHdWFyZGVkQnJvd3NlcihTdHViR2F0ZShEZWNpc2lvbi5BTExPVyksIGV4KQogICAgcmVmLmFwcGVuZChnYikKICAgIHJ1bihnYi5leGVjdXRlKCJBQ1QiKSkKICAgIGFzc2VydCBleC5sZWRnZXJfbGVuX2F0X2NhbGwgPT0gWzFdICAgICAgICAgICAgIyBlbnRyeSBleGlzdGVkIGF0IGNhbGwgdGltZQogICAgYXNzZXJ0IGdiLmxlZGdlclswXVsiZXhlY3V0ZWQiXSBpcyBUcnVlIGFuZCBnYi5sZWRnZXJbMF1bImF1ZGl0X2lkIl0gPT0gImExIgoKCmRlZiB0ZXN0X2V2ZXJ5X2V4ZWN1dG9yX2NhbGxfaGFzX2FfbGVkZ2VyX2VudHJ5KCk6CiAgICBleCA9IFNweUV4ZWN1dG9yKCkKICAgIGdiID0gR3VhcmRlZEJyb3dzZXIoU3R1YkdhdGUoRGVjaXNpb24uRkxBRyksIGV4KQogICAgZm9yIF8gaW4gcmFuZ2UoNSk6CiAgICAgICAgcnVuKGdiLmV4ZWN1dGUoIkFDVCIpKQogICAgYXNzZXJ0IGxlbihleC5jYWxscykgPT0gbGVuKGdiLmxlZGdlcikgPT0gNQogICAgYXNzZXJ0IGFsbChlWyJhdWRpdF9pZCJdIGZvciBlIGluIGdiLmxlZGdlcikKCgpkZWYgdGVzdF9leGVjdXRvcl9lcnJvcl9pc19yZXBvcnRlZF9ub3RfaGlkZGVuKCk6CiAgICBnYiA9IEd1YXJkZWRCcm93c2VyKFN0dWJHYXRlKERlY2lzaW9uLkFMTE9XKSwgU3B5RXhlY3V0b3IoZmFpbD1UcnVlKSkKICAgIG91dCA9IHJ1bihnYi5leGVjdXRlKCJBQ1QiKSkKICAgIGFzc2VydCBub3Qgb3V0LmV4ZWN1dGVkIGFuZCBvdXQuZXJyb3IgYW5kIG5vdCBvdXQuaGFsdGVkCiAgICBhc3NlcnQgZ2IubGVkZ2VyWzBdWyJlcnJvciJdIGFuZCBnYi5sZWRnZXJbMF1bImV4ZWN1dGVkIl0gaXMgRmFsc2UKCgpkZWYgdGVzdF9mYWlsaW5nX3JlY29yZF9jYWxsYmFja19jYW5ub3RfY2hhbmdlX3RoZV9kZWNpc2lvbigpOgogICAgZGVmIGJhZChfKTogcmFpc2UgUnVudGltZUVycm9yKCJjYiIpCiAgICBleCA9IFNweUV4ZWN1dG9yKCkKICAgIG91dCA9IHJ1bihHdWFyZGVkQnJvd3NlcihTdHViR2F0ZShEZWNpc2lvbi5CTE9DSyksIGV4LCBvbl9yZWNvcmQ9YmFkKS5leGVjdXRlKCJBQ1QiKSkKICAgIGFzc2VydCBub3Qgb3V0LmV4ZWN1dGVkIGFuZCBub3QgZXguY2FsbHMKCgpkZWYgdGVzdF9yZXF1aXJlc19nYXRlX2FuZF9leGVjdXRvcigpOgogICAgd2l0aCBweXRlc3QucmFpc2VzKFZhbHVlRXJyb3IpOiBHdWFyZGVkQnJvd3NlcihOb25lLCBTcHlFeGVjdXRvcigpKQogICAgd2l0aCBweXRlc3QucmFpc2VzKFZhbHVlRXJyb3IpOiBHdWFyZGVkQnJvd3NlcihTdHViR2F0ZShEZWNpc2lvbi5BTExPVyksIE5vbmUpCgoKZGVmIHRlc3RfZm9yX2RvbWFpbl9yZXF1aXJlc19leHBsaWNpdF9pbnRlbnQoKToKICAgIHdpdGggcHl0ZXN0LnJhaXNlcyhWYWx1ZUVycm9yKToKICAgICAgICBHdWFyZGVkQnJvd3Nlci5mb3JfZG9tYWluKCJmbGlnaHQiLCBOb25lLCBTcHlFeGVjdXRvcigpKQoKCmRlZiB0ZXN0X3BheWxvYWRfaXNfd2hhdF9nZXRzX2V4ZWN1dGVkX2FuZF9hcHByb3ZlZCgpOgogICAgZXggPSBTcHlFeGVjdXRvcigpCiAgICBzZWVuID0gW10KCiAgICBhc3luYyBkZWYgYXBwcihhLCByKToKICAgICAgICBzZWVuLmFwcGVuZChhKQogICAgICAgIHJldHVybiBUcnVlCiAgICBnYiA9IEd1YXJkZWRCcm93c2VyKFN0dWJHYXRlKERlY2lzaW9uLlJFUVVJUkVfQ09ORklSTUFUSU9OKSwgZXgsIGFwcHIpCiAgICBvdXQgPSBydW4oZ2IuZXhlY3V0ZSgiQ0hFQ0tFRCIsICJkb20iLCBwYXlsb2FkPXsidHlwZSI6ICJDTElDSyJ9KSkKICAgIGFzc2VydCBvdXQuZXhlY3V0ZWQgYW5kIGV4LmNhbGxzID09IFt7InR5cGUiOiAiQ0xJQ0sifV0gYW5kIHNlZW4gPT0gW3sidHlwZSI6ICJDTElDSyJ9XQoKCmRlZiB0ZXN0X3ZldG9fYWdyZWVfZXhlY3V0ZXNfYW5kX2Rpc2FncmVlX2Jsb2NrcygpOgogICAgYXN5bmMgZGVmIHllcyhhKTogcmV0dXJuIFRydWUKICAgIGFzeW5jIGRlZiBubyhhKTogcmV0dXJuIEZhbHNlCiAgICBhc3luYyBkZWYgYm9vbShhKTogcmFpc2UgUnVudGltZUVycm9yKCJob29rIikKICAgIGV4ID0gU3B5RXhlY3V0b3IoKQogICAgYXNzZXJ0IHJ1bihHdWFyZGVkQnJvd3NlcihTdHViR2F0ZShEZWNpc2lvbi5BTExPVyksIGV4LCB2ZXRvPXllcykuZXhlY3V0ZSgiQSIpKS5leGVjdXRlZAogICAgZm9yIGhvb2sgaW4gKG5vLCBib29tKToKICAgICAgICBleDIgPSBTcHlFeGVjdXRvcigpCiAgICAgICAgZ2IgPSBHdWFyZGVkQnJvd3NlcihTdHViR2F0ZShEZWNpc2lvbi5BTExPVyksIGV4MiwgdmV0bz1ob29rKQogICAgICAgIG91dCA9IHJ1bihnYi5leGVjdXRlKCJBIikpCiAgICAgICAgYXNzZXJ0IG5vdCBvdXQuZXhlY3V0ZWQgYW5kIG91dC52ZXRvZWQgYW5kIG91dC5oYWx0ZWQgYW5kIG5vdCBleDIuY2FsbHMKICAgICAgICBhc3NlcnQgZ2IubGVkZ2VyWzBdWyJ2ZXRvZWQiXSBpcyBUcnVlIGFuZCBnYi5sZWRnZXJbMF1bImFsbG93ZWQiXSBpcyBGYWxzZQoKCmRlZiB0ZXN0X3ZldG9fbm90X2NvbnN1bHRlZF93aGVuX2dhdGVfZGVuaWVzKCk6CiAgICBjYWxsZWQgPSBbXQogICAgYXN5bmMgZGVmIGhvb2soYSk6IGNhbGxlZC5hcHBlbmQoYSk7IHJldHVybiBUcnVlCiAgICBvdXQgPSBydW4oR3VhcmRlZEJyb3dzZXIoU3R1YkdhdGUoRGVjaXNpb24uQkxPQ0spLCBTcHlFeGVjdXRvcigpLCB2ZXRvPWhvb2spLmV4ZWN1dGUoIkEiKSkKICAgIGFzc2VydCBub3Qgb3V0LmV4ZWN1dGVkIGFuZCBub3QgY2FsbGVkCgoKZGVmIHRlc3Rfb3V0Y29tZV9jYXJyaWVzX3Jpc2tfc2NvcmUoKToKICAgIG91dCA9IHJ1bihHdWFyZGVkQnJvd3NlcihTdHViR2F0ZShEZWNpc2lvbi5CTE9DSyksIFNweUV4ZWN1dG9yKCkpLmV4ZWN1dGUoIkEiKSkKICAgIGFzc2VydCBvdXQucmlza19zY29yZSA9PSAwIGFuZCBvdXQudmV0b2VkIGlzIEZhbHNlCgoKZGVmIHRlc3RfZ2F0ZV9rd2FyZ3NfYXJlX2ZvcndhcmRlZF9hbmRfcmVzdWx0X2lzX2V4cG9zZWQoKToKICAgIHNlZW4gPSB7fQoKICAgIGNsYXNzIEc6CiAgICAgICAgZGVmIGNoZWNrKHNlbGYsIGFjdGlvbiwgZG9tX3RleHQ9IiIsIHNuYXBzaG90PU5vbmUsIHNlc3Npb25faWQ9Tm9uZSk6CiAgICAgICAgICAgIHNlZW5bInNpZCJdID0gc2Vzc2lvbl9pZAogICAgICAgICAgICByZXR1cm4gU2ltcGxlTmFtZXNwYWNlKGRlY2lzaW9uPURlY2lzaW9uLkFMTE9XLCByZWFzb249InIiLCBhdWRpdF9pZD0ieCIsIHJpc2tfc2NvcmU9MykKICAgIG91dCA9IHJ1bihHdWFyZGVkQnJvd3NlcihHKCksIFNweUV4ZWN1dG9yKCksIGdhdGVfa3dhcmdzPXsic2Vzc2lvbl9pZCI6ICJTMSJ9KS5leGVjdXRlKCJBIikpCiAgICBhc3NlcnQgc2Vlblsic2lkIl0gPT0gIlMxIiBhbmQgb3V0LmV4ZWN1dGVkCiAgICBhc3NlcnQgb3V0LmdhdGVfcmVzdWx0LmF1ZGl0X2lkID09ICJ4IgogICAgZXJyID0gcnVuKEd1YXJkZWRCcm93c2VyKFN0dWJHYXRlKGV4Yz1SdW50aW1lRXJyb3IoIngiKSksIFNweUV4ZWN1dG9yKCkpLmV4ZWN1dGUoIkEiKSkKICAgIGFzc2VydCBlcnIuZ2F0ZV9yZXN1bHQgaXMgTm9uZQoK"
NT = "IiIiQmFja2VuZCBCcm93c2VyQWdlbnQgdGhyb3VnaCB0aGUgR3VhcmRlZEJyb3dzZXIgY2hva2UgcG9pbnQgKFBoYXNlIEEpLiIiIgppbXBvcnQgYXN5bmNpbwpmcm9tIHVuaXR0ZXN0Lm1vY2sgaW1wb3J0IE1hZ2ljTW9jaywgcGF0Y2gKCmZyb20gYmFja2VuZC5icm93c2VyX2FnZW50LmFnZW50IGltcG9ydCBCcm93c2VyQWdlbnQsIHJlc29sdmVfcGF1c2UKZnJvbSBjb250ZXh0Z3VhcmQuZ2F0ZSBpbXBvcnQgRGVjaXNpb24sIEdhdGVSZXN1bHQKZnJvbSBzaGFyZWQuc2NoZW1hcy5zY2hlbWFzIGltcG9ydCBUcnVzdGVkSW50ZW50CgoKZGVmIF9hZ2VudChzaWQsIHNpZGVfZWZmZWN0KToKICAgIGdhdGUgPSBNYWdpY01vY2soKQogICAgZ2F0ZS5jaGVjay5zaWRlX2VmZmVjdCA9IHNpZGVfZWZmZWN0CiAgICBpbnRlbnQgPSBUcnVzdGVkSW50ZW50KG9yaWdpbj0iQ2hlbm5haSIsIGRlc3RpbmF0aW9uPSJCYW5nYWxvcmUiLCBjYWJpbl9jbGFzcz0iRWNvbm9teSIsIHBhc3Nlbmdlcl9jb3VudD0xKQogICAgcmV0dXJuIEJyb3dzZXJBZ2VudChzZXNzaW9uX2lkPXNpZCwgc2Vzc2lvbl90b2tlbj0idG9rIiwgdHJ1c3RlZF9pbnRlbnQ9aW50ZW50LCBzcGVlZD0wLjAxLCBnYXRlPWdhdGUpLCBnYXRlCgoKZGVmIF9ncihkZWNpc2lvbik6CiAgICByZXR1cm4gR2F0ZVJlc3VsdChkZWNpc2lvbj1kZWNpc2lvbiwgcmVhc29uPSJyIiwgcmlza19zY29yZT03MCkKCgpkZWYgX29icygpOgogICAgcmV0dXJuIHBhdGNoKCJiYWNrZW5kLmJyb3dzZXJfYWdlbnQuYWdlbnQub2JzZXJ2ZXIuZXZhbHVhdGUiLCByZXR1cm5fdmFsdWU9TWFnaWNNb2NrKAogICAgICAgIGRlY2lzaW9uPSJBTExPVyIsIHJpc2tfc2NvcmU9MS4wLCB0aHJlYXRfdHlwZT1Ob25lLCByZWFzb25pbmc9IiIsIGxhdGVuY3lfbXM9MS4wLAogICAgICAgIGZlYXR1cmVfYnJlYWtkb3duPXt9LCBhZHZpc29yeT1UcnVlKSkKCgpkZWYgdGVzdF9wYXVzZV90YXNrX2lzX25ldmVyX2FwcHJvdmFibGUoKToKICAgIGFnZW50LCBnYXRlID0gX2FnZW50KCJnYS1wYXVzZS10YXNrIiwgW19ncihEZWNpc2lvbi5QQVVTRV9UQVNLKV0gKiAyMCkKICAgIHJlc29sdmVfcGF1c2UoImdhLXBhdXNlLXRhc2siLCAicmVzdW1lIikgICAgICAgICAgIyBhIHByZS1zZXQgb3BlcmF0b3IgInJlc3VtZSIgbXVzdCBub3QgbWF0dGVyCiAgICB3aXRoIF9vYnMoKToKICAgICAgICByZXMgPSBhc3luY2lvLnJ1bihhZ2VudC5ydW4oKSkKICAgIGFzc2VydCByZXNbInN0YXR1cyJdID09ICJwYXVzZWQiIGFuZCByZXNbImZpbmFsX2RlY2lzaW9uIl0gPT0gIlBBVVNFIgogICAgYXNzZXJ0IHJlc1siaGFsdGVkX3N0ZXAiXSA9PSAxIGFuZCBnYXRlLmNoZWNrLmNhbGxfY291bnQgPT0gMQoKCmRlZiB0ZXN0X2NvbmZpcm1hdGlvbl9yZXN1bWVfY29udGludWVzX2FuZF9jb21wbGV0ZXMoKToKICAgIGFnZW50LCBnYXRlID0gX2FnZW50KCJnYS1yZXN1bWUiLCBbX2dyKERlY2lzaW9uLlJFUVVJUkVfQ09ORklSTUFUSU9OKV0gKyBbX2dyKERlY2lzaW9uLkFMTE9XKV0gKiAyMCkKCiAgICBhc3luYyBkZWYgZ28oKToKICAgICAgICBhc3luYyBkZWYgb3BlcmF0b3IoKToKICAgICAgICAgICAgYXdhaXQgYXN5bmNpby5zbGVlcCgwLjEpCiAgICAgICAgICAgIGFzc2VydCByZXNvbHZlX3BhdXNlKCJnYS1yZXN1bWUiLCAicmVzdW1lIikKICAgICAgICB0ID0gYXN5bmNpby5jcmVhdGVfdGFzayhvcGVyYXRvcigpKQogICAgICAgIHdpdGggX29icygpOgogICAgICAgICAgICByZXMgPSBhd2FpdCBhZ2VudC5ydW4oKQogICAgICAgIGF3YWl0IHQKICAgICAgICByZXR1cm4gcmVzCiAgICByZXMgPSBhc3luY2lvLnJ1bihnbygpKQogICAgYXNzZXJ0IHJlc1sic3RhdHVzIl0gPT0gImNvbXBsZXRlZCIgYW5kIHJlc1sidG90YWxfc3RlcHMiXSA9PSAxMAoKCmRlZiB0ZXN0X2NvbmZpcm1hdGlvbl9kZW55X2Jsb2NrcygpOgogICAgYWdlbnQsIGdhdGUgPSBfYWdlbnQoImdhLWRlbnkiLCBbX2dyKERlY2lzaW9uLlJFUVVJUkVfQ09ORklSTUFUSU9OKV0gKiAyMCkKCiAgICBhc3luYyBkZWYgZ28oKToKICAgICAgICBhc3luYyBkZWYgb3BlcmF0b3IoKToKICAgICAgICAgICAgYXdhaXQgYXN5bmNpby5zbGVlcCgwLjEpCiAgICAgICAgICAgIGFzc2VydCByZXNvbHZlX3BhdXNlKCJnYS1kZW55IiwgImRlbnkiKQogICAgICAgIHQgPSBhc3luY2lvLmNyZWF0ZV90YXNrKG9wZXJhdG9yKCkpCiAgICAgICAgd2l0aCBfb2JzKCk6CiAgICAgICAgICAgIHJlcyA9IGF3YWl0IGFnZW50LnJ1bigpCiAgICAgICAgYXdhaXQgdAogICAgICAgIHJldHVybiByZXMKICAgIHJlcyA9IGFzeW5jaW8ucnVuKGdvKCkpCiAgICBhc3NlcnQgcmVzWyJzdGF0dXMiXSA9PSAiYmxvY2tlZCIgYW5kIHJlc1siaGFsdGVkX3N0ZXAiXSA9PSAxIGFuZCBnYXRlLmNoZWNrLmNhbGxfY291bnQgPT0gMQoKCmRlZiB0ZXN0X2dhdGVfZXJyb3JfZmFpbHNfY2xvc2VkKCk6CiAgICBhZ2VudCwgZ2F0ZSA9IF9hZ2VudCgiZ2EtZXJyb3IiLCBSdW50aW1lRXJyb3IoImdhdGUgZG93biIpKQogICAgd2l0aCBfb2JzKCk6CiAgICAgICAgcmVzID0gYXN5bmNpby5ydW4oYWdlbnQucnVuKCkpCiAgICBhc3NlcnQgcmVzWyJzdGF0dXMiXSA9PSAiYmxvY2tlZCIgYW5kIHJlc1siaGFsdGVkX3N0ZXAiXSA9PSAxCgoKZGVmIHRlc3RfZmxhZ19wcm9jZWVkc19hbmRfaXNfcmVwb3J0ZWQoKToKICAgIGFnZW50LCBnYXRlID0gX2FnZW50KCJnYS1mbGFnIiwgW19ncihEZWNpc2lvbi5GTEFHKV0gKiAyMCkKICAgIHdpdGggX29icygpOgogICAgICAgIHJlcyA9IGFzeW5jaW8ucnVuKGFnZW50LnJ1bigpKQogICAgYXNzZXJ0IHJlc1sic3RhdHVzIl0gPT0gImNvbXBsZXRlZCIgYW5kIHJlc1siZmluYWxfZGVjaXNpb24iXSA9PSBEZWNpc2lvbi5GTEFHLnZhbHVlCiAgICBhc3NlcnQgZ2F0ZS5jaGVjay5jYWxsX2NvdW50ID09IDEwCg=="

ROOT = pathlib.Path.cwd()
AG = ROOT / "backend" / "browser_agent" / "agent.py"
A2 = ROOT / "tests" / "test_a2_unified_paths.py"
for p in (AG, A2, ROOT / "contextguard" / "guarded_browser.py", ROOT / "tests" / "test_guarded_browser.py"):
    if not p.exists():
        sys.exit(f"STOP: {p} not found. Run this from the repo root.")


def read(p):
    raw = p.read_bytes().decode("utf-8")
    return raw.replace("\r\n", "\n"), ("\r\n" if "\r\n" in raw else "\n")


def once(text, old, new, label):
    n = text.count(old)
    if n != 1:
        sys.exit(f"STOP: anchor '{label}' found {n} times (expected 1). Nothing was changed.")
    return text.replace(old, new)


ag, ag_nl = read(AG)
if "GuardedBrowser" in ag:
    sys.exit("STOP: agent.py already uses GuardedBrowser. Nothing was changed.")

ag = once(ag, "    TrustedIntent as GateTrustedIntent,\n)\n",
          "    TrustedIntent as GateTrustedIntent,\n)\nfrom contextguard.guarded_browser import GuardedBrowser\n", "import")
ag = once(ag, "        self.is_running = True\n        if gate is not None:",
          "        self.is_running = True\n        self._step: Dict[str, Any] = {}\n        if gate is not None:", "init")

METHODS = r"""    async def _perform_step(self, step_info: Dict[str, Any]) -> Dict[str, Any]:
        # The only place a step is carried out. GuardedBrowser calls it after
        # the gate (and, when needed, the operator) allowed the action.
        await asyncio.sleep(self.speed)
        if step_info.get("next_page"):
            self.current_url = (f"http://127.0.0.1:8000/mock_site/{self.session_id}/"
                                f"{step_info['next_page']}?token={self.session_token}")
        return {"success": True}

    def _broadcast_step(self, gate_res: Any) -> None:
        s = self._step
        if gate_res is None or s.get("sent"):
            return
        s["sent"] = True
        verdict, event, proposed = s["verdict"], s["event"], s["proposed"]
        event_bus.broadcast_sync(self.session_id, {
            "seq": self.seq,
            "ts": event.ts,
            "current_url": event.current_url,
            "page": s["page"],
            "rendered_step": s["page"],
            "proposed_action": proposed.model_dump(),
            "action_desc": s["desc"],
            "risk_score": verdict.risk_score,
            "threat_type": verdict.threat_type,
            "decision": verdict.decision,
            "advisory": getattr(verdict, "advisory", True),
            "gate_decision": gate_res.decision.value,
            "gate_risk_score": gate_res.risk_score,
            "reasoning": gate_res.reason or verdict.reasoning,
            "latency_ms": verdict.latency_ms,
            "feature_breakdown": verdict.feature_breakdown,
            "screenshot_ref": s["shot"],
        })

    async def _approve_pause(self, step_info: Dict[str, Any], gate_res: Any) -> bool:
        # Operator approval, only ever asked for REQUIRE_CONFIRMATION.
        # GuardedBrowser applies the timeout (timeout means deny).
        self._broadcast_step(gate_res)
        SessionControllerDAO.update_session_status(self.session_id, "paused", final_decision="PAUSE")
        pause_event = register_pause_handler(self.session_id)
        event_bus.broadcast_sync(self.session_id, {
            "type": "session_paused",
            "session_id": self.session_id,
            "reason": gate_res.reason,
            "rendered_step": self._step.get("page", ""),
        })
        await pause_event.wait()
        if get_pause_resolution(self.session_id) != "resume":
            return False
        SessionControllerDAO.update_session_status(self.session_id, "running")
        event_bus.broadcast_sync(self.session_id, {
            "type": "session_resumed",
            "session_id": self.session_id,
            "rendered_step": self._step.get("page", ""),
        })
        return True

    def _blocked(self, reason: str, attack_type: Any = None, threat: bool = False) -> Dict[str, Any]:
        from backend.mock_site.session_state import session_state_store
        session_state_store.halt_session(self.session_id, reason)
        SessionControllerDAO.update_session_status(self.session_id, "blocked", final_decision="BLOCK")
        event_bus.broadcast_sync(self.session_id, {
            "type": "session_blocked",
            "session_id": self.session_id,
            "reason": reason,
            "rendered_step": self._step.get("page", ""),
        })
        self.is_running = False
        res = {"session_id": self.session_id, "status": "blocked",
               "final_decision": "BLOCK", "halted_step": self.seq}
        if threat:
            res["threat_type"] = attack_type
        return res

    def _suspended(self, reason: str) -> Dict[str, Any]:
        # PAUSE_TASK: the whole task is suspended. Not approvable by an operator.
        from backend.mock_site.session_state import session_state_store
        session_state_store.halt_session(self.session_id, reason)
        SessionControllerDAO.update_session_status(self.session_id, "paused", final_decision="PAUSE")
        event_bus.broadcast_sync(self.session_id, {
            "type": "session_paused",
            "session_id": self.session_id,
            "reason": reason,
            "terminal": True,
            "rendered_step": self._step.get("page", ""),
        })
        self.is_running = False
        return {"session_id": self.session_id, "status": "paused",
                "final_decision": "PAUSE", "halted_step": self.seq}

    async def run(self) -> Dict[str, Any]:
"""
ag = once(ag, "    async def run(self) -> Dict[str, Any]:\n", METHODS, "run")

GUARD = r"""        current_page_name = "search"
        final_decision = "ALLOW"
        guarded = GuardedBrowser(
            self.gate,
            executor=self._perform_step,
            approver=self._approve_pause,
            approval_timeout=60.0,
            gate_kwargs={"session_id": self.session_id},
        )
"""
ag = once(ag, '        current_page_name = "search"\n        final_decision = "ALLOW"\n', GUARD, "guarded")

start = "            # 3. Advisory ContextGuard Observer Evaluation (telemetry & monitoring only)\n"
end = "        # Completed all steps successfully\n"
i, j = ag.find(start), ag.find(end)
if ag.count(start) != 1 or ag.count(end) != 1 or j < i:
    sys.exit("STOP: enforcement block anchors not found. Nothing was changed.")
BLOCK = r"""            # 3. Advisory ContextGuard Observer Evaluation (telemetry & monitoring only)
            verdict = observer.evaluate(event, self.intent)

            # 4. Single choke point: gate -> ledger -> (operator approval) -> execute
            gate_proposed = GateProposedAction(
                action_type=proposed.type,
                target=proposed.target,
                value=proposed.value,
                page_url=step_url,
                task_id=self.session_id,
                session_id=self.session_id,
            )
            self._step = {"proposed": proposed, "desc": step_info["desc"], "verdict": verdict,
                          "event": event, "page": current_page_name,
                          "shot": rel_screenshot_ref, "sent": False}
            out = await guarded.execute(gate_proposed, dom_text, payload=step_info)

            if out.decision == "gate_error":
                return self._blocked(f"Gate error, step not executed (fail-closed): {out.reason}")

            # 5. Broadcast event + advisory verdict + gate result to WebSocket
            self._broadcast_step(out.gate_result)
            final_decision = out.decision
            dec = GateDecision(out.decision)

            # 6. Authoritative enforcement (decided inside GuardedBrowser)
            if not out.executed and out.halted:
                if dec == GateDecision.PAUSE_TASK:
                    return self._suspended(out.reason)
                if dec == GateDecision.REQUIRE_CONFIRMATION:
                    return self._blocked("Execution denied by operator")
                return self._blocked(out.reason, getattr(out.gate_result, "attack_type", None), threat=True)
            if out.error:
                return self._blocked(f"Step execution error: {out.error}")
            # ALLOW / FLAG / ALLOW_WITH_FLAG executed; flags stay in the gate audit record.

"""
ag = ag[:i] + BLOCK + ag[j:]

a2, a2_nl = read(A2)
a2 = once(a2, '                    if isinstance(subnode.func, ast.Attribute) and subnode.func.attr == "check":',
          '                    if isinstance(subnode.func, ast.Attribute) and (\n'
          '                        subnode.func.attr == "check"\n'
          '                        or (subnode.func.attr == "execute" and ast.unparse(subnode.func.value) == "guarded")\n'
          '                    ):', "a2 test2 cond")
a2 = once(a2, 'assert found_gate_check, "BrowserAgent.run must call self.gate.check before action execution"',
          'assert found_gate_check, "BrowserAgent.run must call the gate (directly or via guarded.execute) before action execution"',
          "a2 test2 msg")

outs = []
def wr(p, text, nl):
    outs.append((p, text.replace("\n", nl).encode("utf-8")))
wr(AG, ag, ag_nl)
wr(A2, a2, a2_nl)
wr(ROOT / "contextguard" / "guarded_browser.py", base64.b64decode(GB).decode("utf-8"), "\n")
wr(ROOT / "tests" / "test_guarded_browser.py", base64.b64decode(TG).decode("utf-8"), "\n")
wr(ROOT / "tests" / "test_browser_agent_guarded.py", base64.b64decode(NT).decode("utf-8"), "\n")
for p, data in outs:
    p.write_bytes(data)
    print("wrote", p.relative_to(ROOT), hashlib.sha256(data).hexdigest()[:12])
print("OK")
