"""Dataclass models for ttlock_ble: cloud and protocol record types."""

from __future__ import annotations

from .auto_lock_limits import AutoLockLimits
from .card_entry import CardEntry
from .cloud_app import CLOUD_APPS, CloudApp
from .cloud_credentials import CloudCredentials
from .credential import Credential
from .cyclic_schedule import CyclicSchedule
from .device_features import DeviceFeatures
from .device_info import DeviceInfo
from .device_properties import DeviceProperties
from .fingerprint_enrollment_progress import FingerprintEnrollmentProgress
from .fingerprint_entry import FingerprintEntry
from .lock_advertisement import LockAdvertisement
from .lock_command_result import LockCommandResult
from .lock_event import LockEvent
from .lock_sound import LockSound
from .lock_version import LockVersion
from .log_entry import LogEntry
from .passcode_entry import PasscodeEntry
from .site_info import SiteInfo
from .slider_challenge import SliderChallenge
from .validity import Period, Permanent, SingleUse, Validity, Weekly, WeeklyWindow
from .virtual_key import VirtualKey

__all__ = [
    "CLOUD_APPS",
    "AutoLockLimits",
    "CardEntry",
    "CloudApp",
    "CloudCredentials",
    "Credential",
    "CyclicSchedule",
    "DeviceFeatures",
    "DeviceInfo",
    "DeviceProperties",
    "FingerprintEnrollmentProgress",
    "FingerprintEntry",
    "LockAdvertisement",
    "LockCommandResult",
    "LockEvent",
    "LockSound",
    "LockVersion",
    "LogEntry",
    "PasscodeEntry",
    "Period",
    "Permanent",
    "SingleUse",
    "SiteInfo",
    "SliderChallenge",
    "Validity",
    "VirtualKey",
    "Weekly",
    "WeeklyWindow",
]
