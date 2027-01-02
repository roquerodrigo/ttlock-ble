"""Public exception hierarchy for ttlock_ble."""

from __future__ import annotations

from .card_already_enrolled import CardAlreadyEnrolledError
from .card_presented_late import CardPresentedLateError
from .cloud import CloudError
from .cloud_connection import CloudConnectionError
from .credential_already_exists import CredentialAlreadyExistsError
from .credential_not_found import CredentialNotFoundError
from .enrollment_timeout import EnrollmentTimeoutError
from .fingerprint_enrolled_late import FingerprintEnrolledLateError
from .link_lost import LinkLostError
from .lock_rejected import LockRejectedError
from .rejection import rejection_error
from .reply_timeout import ReplyTimeoutError
from .slider_check import SliderCheckError
from .storage_full import StorageFullError
from .ttlock import TTLockError
from .unsupported_feature import UnsupportedFeatureError

__all__ = [
    "CardAlreadyEnrolledError",
    "CardPresentedLateError",
    "CloudConnectionError",
    "CloudError",
    "CredentialAlreadyExistsError",
    "CredentialNotFoundError",
    "EnrollmentTimeoutError",
    "FingerprintEnrolledLateError",
    "LinkLostError",
    "LockRejectedError",
    "ReplyTimeoutError",
    "SliderCheckError",
    "StorageFullError",
    "TTLockError",
    "UnsupportedFeatureError",
    "rejection_error",
]
