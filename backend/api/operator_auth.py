"""Login requirement for operator endpoints.

Uses the accounts and tokens of the approval service (POST /api/auth/login).
Create accounts with: python -m contextguard.approvals_cli
"""
from __future__ import annotations

import os
from typing import Optional

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from contextguard.approvals import has_role, secret_from_env, verify_token

_bearer = HTTPBearer(auto_error=False)


def require_role(minimum: str):
    def dep(request: Request,
            creds: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)) -> dict:
        claims = verify_token(creds.credentials, secret_from_env()) if creds else None
        svc = getattr(request.app.state, "approval_svc", None)
        user = svc.get_user(claims["sub"]) if claims and svc else None
        if not user:
            raise HTTPException(401, "invalid or missing token")
        if not has_role(user["role"], minimum):
            raise HTTPException(403, f"{minimum} role required")
        return user
    return dep


analyst = [Depends(require_role("analyst"))]
approver = [Depends(require_role("approver"))]
