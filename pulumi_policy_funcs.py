"""مولّد تلقائياً — مكتبة pulumi_policy لـ APL.

مكتبة pulumi_policy للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية pulumi_policy، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

PULUMI_POLICY_FUNCS = {
    "مكتبة_بروكسي_ونكنون_تشيكينج_بروكسي": "pulumi_policy.proxy.unknown_checking_proxy",
    "مكتبة_بروكسي_ونكنون_قيمة_خطأ": "pulumi_policy.proxy.UnknownValueError",
    "مكتبة_بوليسي_بوليسي": "pulumi_policy.policy.Policy",
    "مكتبة_بوليسي_بوليسي_إعداد_ستشيما": "pulumi_policy.policy.PolicyConfigSchema",
    "مكتبة_بوليسي_بوليسي_باك": "pulumi_policy.policy.PolicyPack",
    "مكتبة_بوليسي_بوليسي_بروفيدير_ريساورك": "pulumi_policy.policy.PolicyProviderResource",
    "مكتبة_بوليسي_بوليسي_ريساورك": "pulumi_policy.policy.PolicyResource",
    "مكتبة_بوليسي_بوليسي_ريساورك_خيارات": "pulumi_policy.policy.PolicyResourceOptions",
    "مكتبة_بوليسي_بوليسي_كوستوم_تيمياوتس": "pulumi_policy.policy.PolicyCustomTimeouts",
    "مكتبة_بوليسي_بوليسي_كومبليانك_فراميورك": "pulumi_policy.policy.PolicyComplianceFramework",
    "مكتبة_بوليسي_ريساورك_فاليداتيون_ارجس": "pulumi_policy.policy.ResourceValidationArgs",
    "مكتبة_بوليسي_ريساورك_فاليداتيون_ارجس_جلب_إعداد": "pulumi_policy.policy.ResourceValidationArgs.get_config",
    "مكتبة_بوليسي_ريساورك_فاليداتيون_ارجس_نوت_ابليكابل": "pulumi_policy.policy.ResourceValidationArgs.not_applicable",
    "مكتبة_بوليسي_ريساورك_فاليداتيون_بوليسي": "pulumi_policy.policy.ResourceValidationPolicy",
    "مكتبة_بوليسي_ريساورك_فاليداتيون_بوليسي_ريميديات": "pulumi_policy.policy.ResourceValidationPolicy.remediate",
    "مكتبة_بوليسي_ريساورك_فاليداتيون_بوليسي_فاليدات": "pulumi_policy.policy.ResourceValidationPolicy.validate",
    "مكتبة_بوليسي_ريساورك_فاليداتيون_بوليسي_يملك_ريميدياتيون": "pulumi_policy.policy.ResourceValidationPolicy.has_remediation",
    "مكتبة_بوليسي_ريساورك_فاليداتيون_بوليسي_يملك_فاليداتيون": "pulumi_policy.policy.ResourceValidationPolicy.has_validation",
    "مكتبة_بوليسي_ستاك_فاليداتيون_ارجس": "pulumi_policy.policy.StackValidationArgs",
    "مكتبة_بوليسي_ستاك_فاليداتيون_ارجس_جلب_إعداد": "pulumi_policy.policy.StackValidationArgs.get_config",
    "مكتبة_بوليسي_ستاك_فاليداتيون_ارجس_نوت_ابليكابل": "pulumi_policy.policy.StackValidationArgs.not_applicable",
    "مكتبة_بوليسي_ستاك_فاليداتيون_بوليسي": "pulumi_policy.policy.StackValidationPolicy",
    "مكتبة_بوليسي_ستاك_فاليداتيون_بوليسي_فاليدات": "pulumi_policy.policy.StackValidationPolicy.validate",
    "مكتبة_بوليسي_سيفيريتي": "pulumi_policy.policy.Severity",
    "مكتبة_بوليسي_فروم_فاليدات_ريميديات_إلى_ريميديات": "pulumi_policy.policy.from_validate_remediate_to_remediate",
    "مكتبة_بوليسي_يمبتي_ريبورت_فيولاتيون": "pulumi_policy.policy.empty_report_violation",
    "مكتبة_بوليسي_ينفورسيمينت_ليفيل": "pulumi_policy.policy.EnforcementLevel",
    "مكتبة_ديسيرياليز_ديسيرياليز_بروبيرتيس": "pulumi_policy.deserialize.deserialize_properties",
    "مكتبة_ديسيرياليز_سيرياليز_بروبيرتيس": "pulumi_policy.deserialize.serialize_properties",
    "مكتبة_سيكريت_سيكريت": "pulumi_policy.secret.Secret",
    "مكتبة_سيكريت_سيكريتس_بريسيرفينج_بروكسي": "pulumi_policy.secret.secrets_preserving_proxy",
}

PULUMI_POLICY_CONSTS = {
    "مكتبة_بروكسي_ونكنون_ARRAY_VALUE": "pulumi_policy.proxy.UNKNOWN_ARRAY_VALUE",
    "مكتبة_بروكسي_ونكنون_ASSET_VALUE": "pulumi_policy.proxy.UNKNOWN_ASSET_VALUE",
    "مكتبة_بروكسي_ونكنون_ارتشيف_VALUE": "pulumi_policy.proxy.UNKNOWN_ARCHIVE_VALUE",
    "مكتبة_بروكسي_ونكنون_بولين_VALUE": "pulumi_policy.proxy.UNKNOWN_BOOLEAN_VALUE",
    "مكتبة_بروكسي_ونكنون_رقم_VALUE": "pulumi_policy.proxy.UNKNOWN_NUMBER_VALUE",
    "مكتبة_بروكسي_ونكنون_نص_VALUE": "pulumi_policy.proxy.UNKNOWN_STRING_VALUE",
    "مكتبة_بروكسي_ونكنون_وبجيكت_VALUE": "pulumi_policy.proxy.UNKNOWN_OBJECT_VALUE",
    "مكتبة_بوليسي_فيرسيون": "pulumi_policy.policy.VERSION",
    "مكتبة_ديسيرياليز_سبيسيال_ASSET_SIG": "pulumi_policy.deserialize.SPECIAL_ASSET_SIG",
    "مكتبة_ديسيرياليز_سبيسيال_SIG_KEY": "pulumi_policy.deserialize.SPECIAL_SIG_KEY",
    "مكتبة_ديسيرياليز_سبيسيال_ارتشيف_SIG": "pulumi_policy.deserialize.SPECIAL_ARCHIVE_SIG",
    "مكتبة_ديسيرياليز_سبيسيال_سيكريت_SIG": "pulumi_policy.deserialize.SPECIAL_SECRET_SIG",
    "مكتبة_فيرسيون_فيرسيون": "pulumi_policy.version.VERSION",
}

IMPORT_MODULES = ['pulumi_policy', 'pulumi_policy.deserialize', 'pulumi_policy.policy', 'pulumi_policy.proxy', 'pulumi_policy.secret', 'pulumi_policy.version']
IMPORT_CHECK = r"(?<![\w.])(?:pulumi_policy)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

PULUMI_POLICY_HELP = [
    "# pulumi_policy - مكتبة pulumi_policy للغة APL",
]

_PULUMI_POLICY_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _pulumi_policy_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in PULUMI_POLICY_CONSTS:
        return PULUMI_POLICY_CONSTS[word]
    if word in PULUMI_POLICY_FUNCS:
        return PULUMI_POLICY_FUNCS[word] + (open_paren or "")
    return match.group(0)


def PULUMI_POLICY_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _PULUMI_POLICY_TOKEN.sub(_pulumi_policy_replace, text)
