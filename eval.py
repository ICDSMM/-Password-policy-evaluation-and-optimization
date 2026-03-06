import string
import itertools
import time

# 1. 加载 weak_password.txt 字典
def load_weak_password_dict():
    weak_pwds = set()
    try:
        with open("weak_password.txt", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                pwd = line.strip()
                if pwd:
                    weak_pwds.add(pwd)
    except FileNotFoundError:
        print("弱密码字典文件未找到：weak_password.txt请检查文件路径")
    return weak_pwds
    
# 2. 字典攻击测试
def dictionary_attack_test(target_pwd, weak_dict, limit=1500000):
    for index, word in enumerate(weak_dict, 1):
        if target_pwd == word:
            return True, index
        if index >= limit:
            return False, index

    return False, len(weak_dict)
# 自动分析密码的字符集类型，返回对应的字符集大小和类型描述
def analyze_password_charset(password):
    # 初始化字符类型标记
    has_digit = False    # 是否含数字
    has_lower = False    # 是否含小写字母
    has_upper = False    # 是否含大写字母
    has_special = False  # 是否含特殊字符（非字母/数字）

    # 遍历密码字符，判断类型
    for c in password:
        if c.isdigit():
            has_digit = True
        elif c.islower():
            has_lower = True
        elif c.isupper():
            has_upper = True
        else:
            has_special = True  # 非字母/数字均视为特殊字符

    # 匹配字符集（按「最小贴合」原则：仅包含密码实际用到的字符类型）
    if only_digit := (has_digit and not has_lower and not has_upper and not has_special):
        return 10, "纯数字（0-9）"
    elif digit_lower := (has_digit and has_lower and not has_upper and not has_special):
        return 36, "数字+小写字母（0-9+a-z）"
    elif digit_lower_upper := (has_digit and has_lower and has_upper and not has_special):
        return 62, "数字+大小写字母（0-9+a-z+A-Z）"
    elif has_special:
        # 常见特殊字符集（32个）+ 数字+大小写字母 → 94个
        return 94, "数字+大小写字母+特殊字符（0-9+a-z+A-Z+!@#$%^&*等）"
    elif only_lower := (has_lower and not has_digit and not has_upper and not has_special):
        return 26, "纯小写字母（a-z）"
    elif only_upper := (has_upper and not has_digit and not has_lower and not has_special):
        return 26, "纯大写字母（A-Z）"
    else:
        # 默认36（数字+小写）
        return 36, "默认（数字+小写字母）"
    
# 3. 暴力破解测试
def brute_force_strength_test(target_pwd, max_len=8, max_attempts=1000000):
    
    charset = analyze_password_charset(target_pwd)
    if charset[1] == "纯数字（0-9）":
        char_pool = string.digits
    elif charset[1] == "纯小写字母（a-z）":
        char_pool = string.ascii_lowercase
    elif charset[1] == "数字+小写字母（0-9+a-z）":
        char_pool = string.ascii_lowercase + string.digits
    elif charset[1] == "纯大写字母（A-Z）":
        char_pool = string.ascii_uppercase
    elif charset[1] == "数字+大小写字母（0-9+a-z+A-Z）":
        char_pool = string.ascii_letters + string.digits
    elif charset[1] == "数字+大小写字母+特殊字符（0-9+a-z+A-Z+!@#$%^&*等）":
        char_pool = string.punctuation + string.ascii_letters + string.digits
    else:
        # 默认36（数字+小写）
        char_pool = string.ascii_lowercase + string.digits

    attempts = 0

    for length in range(1, max_len + 1):
        for combo in itertools.product(char_pool, repeat=length):
            attempts += 1
            guess = ''.join(combo)

            if guess == target_pwd:
                return True, attempts

            if attempts >= max_attempts:
                return False, attempts

    return False, attempts

# 4. 密码复杂度评估（按策略要求检查）
def evaluate_password_strength(password, policy, weak_dict):
    """
    按策略评估密码强度：
    1. 长度要求
    2. 大小写字母
    3. 数字
    4. 特殊字符
    5. 弱密码检测
    """
    score = 100
    problems = []
    # 适配用户的大写键名（MIN_LENGTH/MAX_FOR_REQUIREMENTS等）
    min_length = policy["MIN_LENGTH"]
    max_for_requirements = policy.get("MAX_FOR_REQUIREMENTS", None)  # GitHub策略特有
    require_upper = policy.get("REQUIRE_UPPER", False)
    require_lower = policy.get("REQUIRE_LOWER", False)
    require_digit = policy.get("REQUIRE_DIGIT", False)
    require_special = policy.get("REQUIRE_SPECIAL", False)

    # 1. 基础长度检查（所有场景必须满足≥8位）
    if len(password) < min_length:
        score -= 20
        problems.append(f"密码长度不足，应≥{min_length}位")
    elif len(password) >= min_length + 4:
        score += 5  # 超长加分（不超过100）
        score = min(score, 100)

    # 2. 字符类型检查（核心：适配GitHub分级规则）
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)

    # 仅当是GitHub策略且长度≤14时，才强制检查小写+数字
    if max_for_requirements is not None and len(password) <= max_for_requirements:
        # GitHub策略：长度≤14，必须有小写+数字
        if not has_lower:
            score -= 15
            problems.append("缺少小写字母（长度≤14位时强制要求）")
        if not has_digit:
            score -= 15
            problems.append("缺少数字（长度≤14位时强制要求）")
    # 长度≥15时，跳过GitHub策略的字符强制检查
    elif max_for_requirements is not None and len(password) >= max_for_requirements + 1:
        pass  # 15位及以上，无需检查小写/数字
    # 非GitHub策略（优化策略）：按原有规则检查所有字符要求
    else:
        if require_upper and not has_upper:
            score -= 15
            problems.append("缺少大写字母")
        if require_lower and not has_lower:
            score -= 15
            problems.append("缺少小写字母")
        if require_digit and not has_digit:
            score -= 15
            problems.append("缺少数字")
        if require_special and not has_special:
            score -= 15
            problems.append("缺少特殊字符")

    # 3. 弱密码检查（通用规则）
    if password in weak_dict:
        score -= 20
        problems.append("该密码在弱密码字典中")

    # 4. 强度等级映射
    if score >= 95:
        level = "极强"
    elif score >= 80:
        level = "较强"
    elif score >= 60:
        level = "中等"
    else:
        level = "较弱"

    # 5. 判断是否通过（无问题即通过）
    passed = len(problems) == 0

    return {
        "score": score,
        "passed": passed,
        "problems": problems,
        "level": level
    }

# 5. 性能评估
def performance_evaluation(hash_func):
    print("\n 性能评估")

    # 哈希性能
    start = time.time()
    for _ in range(1000):
        hash_func("PerformanceTest123!")
    hash_cost = (time.time() - start) / 1000

    print(f"1. 哈希平均耗时：{hash_cost:.8f} 秒/次")

    # 暴力破解测试
    start = time.time()
    brute_force_strength_test("123456", max_len=6)
    print(f"2. 暴力破解纯数字模拟耗时：{time.time() - start:.4f} 秒")


    start = time.time()
    brute_force_strength_test("abc123", max_len=6)
    print(f"3. 暴力破解小写字母 + 数字模拟耗时：{time.time() - start:.4f} 秒")

    print(" 性能评估结束 \n")



# 6. 理论暴力破解时间估算（不实际破解）
def estimate_bruteforce_time(password, charset_size=None, attempts_per_second=100000):
    """
    password: 待评估密码
    charset_size: 字符集大小（数字+小写=36；大小写+数字=62；全字符≈70）
    attempts_per_second: 每秒尝试次数（真实电脑一般 5万 ~ 20万）
    """
    if charset_size is None:
        charset_size, charset_desc = analyze_password_charset(password)
    else:
        # 手动指定时，匹配描述
        charset_desc_map = {
            10: "纯数字（0-9）",
            26: "纯字母（a-z/A-Z）",
            36: "数字+小写字母（0-9+a-z）",
            62: "数字+大小写字母（0-9+a-z+A-Z）",
            94: "数字+大小写字母+特殊字符"
        }
        charset_desc = charset_desc_map.get(charset_size, f"自定义（{charset_size}个字符）")

    length = len(password)

    # 总组合数 = 字符集大小 ^ 密码长度
    total_combinations = pow(charset_size, length)

    # 估算时间（秒）
    seconds = total_combinations / attempts_per_second

    # 秒 → 分钟 → 小时 → 天 → 年
    minutes = seconds / 60
    hours = minutes / 60
    days = hours / 24
    years = days / 365

    return {
        "charset_size": charset_size,       # 字符集大小
        "charset_desc": charset_desc,       # 字符集描述
        "password_length": length,          # 密码长度
        "total_combinations": total_combinations,  # 总组合数
        "seconds": seconds,
        "minutes": minutes,
        "hours": hours,
        "days": days,
        "years": years
    }
