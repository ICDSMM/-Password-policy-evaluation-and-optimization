from eval import *
from policy_and_security import *
from datetime import *
from storage import *

# 程序启动时加载持久化数据
storage_data = load_data()
stored_hash = storage_data["stored_hash"]
pwd_create_time = storage_data["pwd_create_time"]

def evaluate_github_policy(weak_dict):
    print("\n GitHub现有密码策略安全性评估")
    test_pwd = input("请输入测试密码(至少8位且含数字+小写字母,或至少15位任意字符): ")

    # 字典攻击
    found, cnt = dictionary_attack_test(test_pwd, weak_dict)
    print("1. 字典攻击结果：", "容易被破解" if found else "未命中", f"（尝试 {cnt} 次）")

    # 暴力破解
    found, cnt = brute_force_strength_test(test_pwd)
    print("2. 暴力破解模拟：", "容易被破解" if found else "未命中", f"（尝试 {cnt} 次）")

    # 理论暴力破解时间估计
    print("3. 理论暴力破解时间估算 ")
    info = estimate_bruteforce_time(test_pwd, attempts_per_second=100000)
    print(f"   密码长度：{info['password_length']}")
    print(f"   字符集类型：{info['charset_desc']}（大小：{info['charset_size']}）")
    print(f"   全部组合数量：{info['total_combinations']:,}")  # 加千分位，更易读
    print("估算破解时间（按每秒10万次尝试）：")
    print(f"{info['seconds']:.2f} 秒 =  {info['minutes']:.2f} 分钟 = {info['hours']:.2f} 小时 = {info['days']:.2f} 天 = {info['years']:.2f} 年")

    # 基于GitHub原策略的强度评估
    print("4. 基于GitHub原策略的强度评估")
    res = evaluate_password_strength(test_pwd, GITHUB_POLICY, weak_dict)
    print(f"   得分：{res['score']} 分")
    print(f"   强度等级：{res['level']}")  # 输出强度等级
    print(f"   是否通过原策略：{'通过' if res['passed'] else '未通过'}")
    print(f"   问题列表：{res['problems'] if res['problems'] else '无'}")


def main():
    weak_dict = load_weak_password_dict()
    global stored_hash, pwd_create_time

    print("密码策略评估与优化工具")

    while True:
        print("\n 功能菜单")
        print("1. 评估GitHub现有策略安全性")
        print("2. 评估当前密码强度")
        print("3. 生成符合优化策略的安全密码（含加盐哈希）")
        print("4. 模拟登录（含账户锁定机制）")
        print("5. 检查密码有效期")
        print("6. 性能评估")
        print("7. 手动调整密码创建时间")
        print("8. 退出程序")
        

        choice = input("请输入功能编号(1-8): ")

        if choice == "1":
            evaluate_github_policy(weak_dict)

        elif choice == "2":
            pwd = input("请输入要评估的密码：")
            res = evaluate_password_strength(pwd, OPTIMIZED_POLICY, weak_dict)
            print("\n 优化策略评估结果")
            print("得分：", res["score"])
            print("是否通过：", "通过" if res["passed"] else "未通过")
            print("问题列表：", res["problems"])

        elif choice == "3":
            for i in range(10):
                pwd = generate_secure_password(OPTIMIZED_POLICY)
                print(f"\n 生成第{i+1}组安全密码：", pwd)
                stored_hash = hash_password_with_salt(pwd)
                print("加盐哈希存储：", stored_hash)
                pwd_create_time = datetime.now()

        elif choice == "4":
            locked, remain = check_account_lockout(OPTIMIZED_POLICY)
            if locked:
                print(f"账户已锁定！剩余 {remain} 分钟")
                continue

            pwd = input("请输入登录密码：")
            if stored_hash and verify_hashed_password(stored_hash, pwd):
                print("登录成功！")
            else:
                print("密码错误！")
                record_failed_attempt(OPTIMIZED_POLICY)

        elif choice == "5":
            expired, remain = check_password_expiry(pwd_create_time, OPTIMIZED_POLICY)
            if expired:
                print("密码已过期，请及时更改")
            else:
                print(f"密码未过期，剩余 {remain} 天")

        elif choice == "6":
            performance_evaluation(hash_password_with_salt)
        # 新增：处理9号功能 - 手动调整创建时间
        elif choice == "7":
            # 先检查是否有生成过密码（避免无密码时调整）
            if not stored_hash:
                print("还未生成过密码！请先执行[3. 生成安全密码]")
                continue
            
            # 引导用户输入要模拟的使用天数
            try:
                days = int(input("请输入要模拟密码已使用的天数："))
                if days < 0:
                    print("请输入非负整数！")
                    continue
            except ValueError:
                print("输入无效！请输入数字（如91）")
                continue
            
            # 调用函数修改创建时间并保存
            new_time = update_pwd_create_time(days)
            pwd_create_time = new_time
            
            # 友好提示
            print(f"\n密码创建时间已修改为：{new_time.strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"模拟密码已使用 {days} 天（优化策略有效期90天）")
            # 即时反馈是否过期
            expired, remain = check_password_expiry(pwd_create_time, OPTIMIZED_POLICY)
            if expired:
                print("当前密码状态：已过期")
            else:
                print(f"当前密码状态：未过期，剩余 {remain} 天")
            continue

        elif choice == "8":
            print("工具退出！")
            break

        
        else:
            print("输入错误，请输入 1-7！")


if __name__ == "__main__":
    main()