import json
import os
from datetime import *

STORAGE_FILE = "password_data.json"

def serialize_datetime(obj):
    """将datetime对象转换为可序列化的字符串"""
    if isinstance(obj, datetime):
        return obj.isoformat()
    elif obj is None:  # 兼容None值（账户未锁定时的locked_until）
        return None
    raise TypeError("Type not serializable")


def deserialize_datetime(iso_str):
    """将ISO格式字符串/None转换为datetime对象/None"""
    if iso_str is None or iso_str == "":
        return None
    try:
        return datetime.fromisoformat(iso_str)
    except ValueError:  # 兼容异常格式，避免程序崩溃
        return datetime.now()

def save_data(account_lockout, stored_hash, pwd_create_time):
    """保存全量数据到JSON文件（兼容None值）"""
    data = {
        "account_lockout": {
            "failed_attempts": account_lockout.get("failed_attempts", 0),  # 容错：键不存在时用默认值
            "locked_until": serialize_datetime(account_lockout.get("locked_until"))
        },
        "stored_hash": stored_hash,
        "pwd_create_time": serialize_datetime(pwd_create_time)
    }
    with open(STORAGE_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def load_data():
    """从JSON文件加载数据，返回默认值如果文件不存在/格式异常"""
    default_data = {
        "account_lockout": {
            "failed_attempts": 0,
            "locked_until": None
        },
        "stored_hash": None,
        "pwd_create_time": datetime.now()
    }
    if not os.path.exists(STORAGE_FILE):
        return default_data
    
    try:  # 新增：捕获JSON解析异常，避免文件损坏导致程序崩溃
        with open(STORAGE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        return default_data
    
    # 反序列化日期时间（容错处理）
    data["account_lockout"]["locked_until"] = deserialize_datetime(
        data["account_lockout"].get("locked_until")
    )
    data["pwd_create_time"] = deserialize_datetime(
        data.get("pwd_create_time")
    ) or datetime.now()
    
    # 补充缺失的键（避免旧数据结构不完整）
    if "failed_attempts" not in data["account_lockout"]:
        data["account_lockout"]["failed_attempts"] = 0
    if "locked_until" not in data["account_lockout"]:
        data["account_lockout"]["locked_until"] = None
    
    return data

# 优化：更新密码创建时间（确保参数传递正确）
def update_pwd_create_time(days):
    """
    修改密码创建时间，模拟密码已使用days天
    :param days: 要模拟使用的天数（正数=往前推，负数=往后推）
    """
    # 加载现有数据（确保数据结构完整）
    data = load_data()
    # 计算新的创建时间：当前时间 - days天
    new_create_time = datetime.now() - timedelta(days=days)
    data["pwd_create_time"] = new_create_time
    # 重新保存全量数据（用加载的完整数据，避免参数缺失）
    save_data(
        data["account_lockout"],  # 用加载的account_lockout，确保结构完整
        data["stored_hash"],      # 保留原有哈希值
        new_create_time           # 新的创建时间
    )
    return new_create_time