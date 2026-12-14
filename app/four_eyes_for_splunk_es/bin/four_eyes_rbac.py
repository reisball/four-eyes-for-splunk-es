"""Pure permission mapping for the Four Eyes RBAC contract."""


VIEW_CAPABILITY = "four_eyes_view"
SUBMIT_CAPABILITY = "four_eyes_submit"
DECIDE_CAPABILITY = "four_eyes_decide"
OPERATE_CAPABILITY = "four_eyes_operate"
ADMIN_CAPABILITY = "admin_all_objects"


def permission_context(capabilities):
    capabilities = {str(value) for value in (capabilities or [])}
    is_admin = ADMIN_CAPABILITY in capabilities
    return {
        "can_view": is_admin or VIEW_CAPABILITY in capabilities,
        "can_submit": is_admin or SUBMIT_CAPABILITY in capabilities,
        "can_decide": is_admin or DECIDE_CAPABILITY in capabilities,
        "can_operate": is_admin or OPERATE_CAPABILITY in capabilities,
    }
