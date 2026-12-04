def is_lock_on_users(sql: str) -> bool:
    return '"users_user"' in sql and sql.endswith("FOR UPDATE")
