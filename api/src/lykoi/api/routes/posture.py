# SPDX-License-Identifier: AGPL-3.0-or-later
"""Posture: how each security domain is doing."""

from fastapi import APIRouter

from lykoi.api.problems import not_implemented
from lykoi.api.routes.common import PostureRead
from lykoi.api.schemas import PostureOut

router = APIRouter(tags=["posture"])


@router.get("/v1/posture")
async def get_posture(principal: PostureRead) -> PostureOut:
    """A score and open findings per domain: endpoint, cloud, vulnerability, identity…"""
    raise not_implemented()
