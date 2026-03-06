import secrets
import hashlib
import string
import random
from datetime import datetime, timedelta

# 1. GitHub现有策略 & 优化策略
# GitHub现有密码策略
GITHUB_POLICY = {
    "MIN_LENGTH": 8,          # 至少8位
    "MAX_FOR_REQUIREMENTS": 14, # 长度≤14时需要强制验证（数字+小写）
    "REQUIRE_UPPER": False,   # 无强制大写
    "REQUIRE_LOWER": True,    # 长度≤14时需小写字母
    "REQUIRE_DIGIT": True,    # 长度≤14时需数字
    "REQUIRE_SPECIAL": False, # 无强制特殊字符
    "PASSWORD_EXPIRY_DAYS": 0,# 无有效期
    "MAX_FAILED_ATTEMPTS": 10,# 公开规则：多次错误后锁定
    "LOCKOUT_MINUTES": 15     # 锁定15分钟
}

# 优化后的密码策略
OPTIMIZED_POLICY = {
    "MIN_LENGTH": 12,          # 提升至≥12位
    "MAX_FOR_REQUIREMENTS": None,
    "REQUIRE_UPPER": True,     # 强制大写
    "REQUIRE_LOWER": True,     # 强制小写
    "REQUIRE_DIGIT": True,     # 强制数字
    "REQUIRE_SPECIAL": True,   # 强制特殊字符
    "PASSWORD_EXPIRY_DAYS": 90,# 90天有效期
    "MAX_FAILED_ATTEMPTS": 5,  # 5次错误锁定
    "LOCKOUT_MINUTES": 30      # 锁定30分钟
}

# 2. 根据优化策略生成一个安全密码
def generate_secure_password(policy):
    pools = []
    if policy["REQUIRE_UPPER"]: pools.append(string.ascii_uppercase)
    if policy["REQUIRE_LOWER"]: pools.append(string.ascii_lowercase)
    if policy["REQUIRE_DIGIT"]: pools.append(string.digits)
    if policy["REQUIRE_SPECIAL"]: pools.append("!@#$%^&*(),.?\":{}|<>")

    pwd = []

    # 保证每类字符至少出现一次
    for pool in pools:
        pwd.append(secrets.choice(pool))

    min_length = policy.get("MIN_LENGTH", 12)
    target_length = random.randint(min_length, 15)

    # 补足长度
    all_chars = "".join(pools)
    while len(pwd) < target_length:
        pwd.append(secrets.choice(all_chars))

    random.shuffle(pwd)

    return ''.join(pwd)

# 3. 加盐哈希（模拟GitHub的bcrypt）
def hash_password_with_salt(password):
    salt = secrets.token_hex(8)# 随机盐值
    digest = hashlib.sha256((password + salt).encode()).hexdigest()
    return f"{salt}:{digest}" # 盐值+哈希值拼接

# 验证输入密码是否匹配哈希值
def verify_hashed_password(stored_hash, input_pwd):
    salt, digest = stored_hash.split(":")
    calc = hashlib.sha256((input_pwd + salt).encode()).hexdigest()
    return calc == digest

# 4. 密码有效期检测
def check_password_expiry(create_time, policy):
    days = policy["PASSWORD_EXPIRY_DAYS"]
    if days == 0:
        return False, 0    # 无有效期 

    deadline = create_time + timedelta(days=days)
    now = datetime.now()

    if now > deadline:
        return True, 0

    remaining_days = (deadline - now).days
    return False, remaining_days

# 5. 登录失败次数与账户锁定
account_lockout = {
    "failed_attempts": 0,
    "locked_until": None,
}

def check_account_lockout(policy):
    now = datetime.now()
    until = account_lockout["locked_until"]
    if until and now < until:
        # 账户仍在锁定中，返回锁定状态
        remain = int((until - now).total_seconds() // 60)
        return True, remain
    # 仅当“之前处于锁定状态、现在解锁”时，才重置失败次数
    if until and now >= until:
        account_lockout["failed_attempts"] = 0
        account_lockout["locked_until"] = None  # 清空锁定状态，避免重复判断
    # 正常未锁定状态（从未锁定过），不重置失败次数
    return False, 0

def record_failed_attempt(policy):
    account_lockout["failed_attempts"] += 1

    if account_lockout["failed_attempts"] >= policy["MAX_FAILED_ATTEMPTS"]:
        lock_minutes = policy["LOCKOUT_MINUTES"]
        account_lockout["locked_until"] = datetime.now() + timedelta(minutes=lock_minutes)
        print(f"多次输入错误，账户已锁定 {lock_minutes} 分钟！")