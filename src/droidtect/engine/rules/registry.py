from droidtect.domain.scan import ScanProfile
from droidtect.engine.rules.contract import Rule
from droidtect.engine.rules.expanded import EXPANDED_RULES
from droidtect.engine.rules.inventory import COMPONENTS, PERMISSIONS, SIGNING
from droidtect.engine.rules.manifest import BACKUP, CLEARTEXT, DEBUGGABLE

RULE_SET_VERSION = "1.1.0"
_BUILTINS = (DEBUGGABLE, BACKUP, COMPONENTS, PERMISSIONS, CLEARTEXT, SIGNING)
_PROFILES = (
    ScanProfile(
        "standard", "Standard", tuple(rule.metadata.rule_id for rule in _BUILTINS)
    ),
    ScanProfile(
        "manifest",
        "Manifest only",
        tuple(rule.metadata.rule_id for rule in _BUILTINS if rule is not SIGNING),
    ),
    ScanProfile(
        "expanded",
        "Expanded",
        tuple(rule.metadata.rule_id for rule in (*_BUILTINS, *EXPANDED_RULES)),
    ),
)


class RuleRegistry:
    def __init__(
        self, rules: tuple[Rule, ...], profiles: tuple[ScanProfile, ...]
    ) -> None:
        self._rules = {rule.metadata.rule_id: rule for rule in rules}
        self._profiles = {profile.profile_id: profile for profile in profiles}
        if len(self._rules) != len(rules) or len(self._profiles) != len(profiles):
            raise ValueError("Rule and profile IDs must be unique.")
        for profile in profiles:
            if not profile.rule_ids or len(set(profile.rule_ids)) != len(
                profile.rule_ids
            ):
                raise ValueError("Profiles must contain unique rule IDs.")
            if any(rule_id not in self._rules for rule_id in profile.rule_ids):
                raise ValueError("A profile references an unknown rule.")

    @property
    def profiles(self) -> tuple[ScanProfile, ...]:
        return tuple(self._profiles.values())

    def resolve(self, profile_id: str) -> tuple[ScanProfile, tuple[Rule, ...]]:
        try:
            profile = self._profiles[profile_id]
        except KeyError:
            raise ValueError("The selected scan profile is unavailable.") from None
        return profile, tuple(self._rules[rule_id] for rule_id in profile.rule_ids)

    def with_custom(self, rules: tuple[Rule, ...]) -> "RuleRegistry":
        if not rules:
            return self
        ids = tuple(rule.metadata.rule_id for rule in rules)
        profiles = tuple(
            ScanProfile(profile.profile_id, profile.title, profile.rule_ids + ids)
            if profile.profile_id == "expanded"
            else profile
            for profile in self.profiles
        )
        return RuleRegistry((*self._rules.values(), *rules), profiles)


BUILTIN_REGISTRY = RuleRegistry((*_BUILTINS, *EXPANDED_RULES), _PROFILES)
