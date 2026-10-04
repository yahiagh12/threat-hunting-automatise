"""Schéma d'alerte — source unique de vérité : engine/src/models.py.

Décision de Yahia (chef de projet), 2026-10-04 : un seul schéma, celui du
moteur, parce que c'est le moteur qui produit les alertes. Ce module ne
définit plus rien ; il réexporte, pour que la couche enrichissement et la
couche détection ne puissent pas diverger à nouveau.

Repris de l'implémentation de Youssef : le type d'observable `url`.
"""

from __future__ import annotations

from engine.src.models import SEVERITY_WEIGHT, Alert, Observable, Severity, Status

__all__ = ["SEVERITY_WEIGHT", "Alert", "Observable", "Severity", "Status"]
