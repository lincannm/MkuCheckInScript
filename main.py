""" https://blog.linc.work/article/dfd1638c.html """

import logging
import json
import argparse
from pathlib import Path
import re
import sys
import os
import time
import unicodedata
from datetime import date, datetime
from playwright.sync_api import sync_playwright
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
import requests
from requests import Response
import base64

if sys.platform == "win32":
    os.system("")

""" 终端样式 """

ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_RED = "\033[31m"
ANSI_GREEN = "\033[32m"
ANSI_YELLOW = "\033[33m"
ANSI_BLUE = "\033[34m"
ANSI_CYAN = "\033[36m"
ANSI_BRIGHT_CYAN = "\033[96m"
ANSI_HIGHLIGHT = "\033[1;33m"  # 加粗黄字

# 学号末尾高亮的位数
ID_HIGHLIGHT_LEN = 3

def _color_enabled() -> bool:
    """判断当前终端是否需要输出 ANSI 颜色"""
    # 显式强制开启优先，其次遵循 NO_COLOR，最后看终端是否支持
    force_color = os.environ.get("FORCE_COLOR")
    if force_color is not None:
        return force_color.strip().lower() not in ("", "0", "false")
    if "NO_COLOR" in os.environ:
        return False
    try:
        return sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False

USE_COLOR = _color_enabled()

def style(text: str, *codes: str) -> str:
    """给文本叠加 ANSI 样式，终端不支持颜色时原样返回"""
    if not USE_COLOR or not codes:
        return text
    return "".join(codes) + text + ANSI_RESET

def success_text(text: str) -> str:
    return style(text, ANSI_BOLD, ANSI_GREEN)

def error_text(text: str) -> str:
    return style(text, ANSI_BOLD, ANSI_RED)

def warning_text(text: str) -> str:
    return style(text, ANSI_BOLD, ANSI_YELLOW)

def muted_text(text: str) -> str:
    return style(text, ANSI_DIM)

def display_width(text: str) -> int:
    """按终端显示宽度计算文本长度（中文等全角字符占 2 列）"""
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in str(text))

def pad_text(text: str, width: int) -> str:
    """按终端显示宽度右补空格"""
    text = str(text)
    return text + " " * max(0, width - display_width(text))

def format_name(name: str) -> str:
    """姓名高亮：加粗亮青色"""
    return style(name, ANSI_BOLD, ANSI_BRIGHT_CYAN)

def format_username(username: str) -> str:
    """学号整体弱化，末尾 3 位高亮"""
    username = str(username).strip()
    if len(username) <= ID_HIGHLIGHT_LEN:
        return style(username, ANSI_HIGHLIGHT)
    head = username[:-ID_HIGHLIGHT_LEN]
    tail = username[-ID_HIGHLIGHT_LEN:]
    return muted_text(head) + style(tail, ANSI_HIGHLIGHT)

def format_account(account: dict) -> str:
    """统一的账号显示：姓名 (学号)"""
    return f"{format_name(account['name'])} ({format_username(account['username'])})"

def print_banner(title: str) -> None:
    """打印醒目的分节标题"""
    print()
    print(muted_text("=" * 50))
    print(style(title, ANSI_BOLD, ANSI_CYAN))
    print(muted_text("=" * 50))

""" 解析命令行参数 """

parser = argparse.ArgumentParser(description="MKU 学工系统自动打卡脚本")
parser.add_argument("-d", "--debug", action="store_true", help="启用调试日志输出")
parser.add_argument("-c", "--only-checkin", action="store_true", help="仅打卡")
parser.add_argument("-s", "--only-screenshot", action="store_true", help="仅截图打卡记录")
parser.add_argument("-p", "--prompt", action="store_true",
                    help="选中账号后先询问确认再打卡（默认不询问）")
account_selection = parser.add_mutually_exclusive_group()
account_selection.add_argument("-a", "--accounts", type=int, nargs="+",
                               help="指定要处理的账号序号，支持多个，例如：-a 1 3 5")
account_selection.add_argument("-i", "--id-suffix", type=str, nargs="+", metavar="SUFFIX",
                               help="按学号末尾数字选择账号，例如：-i 13 选择学号以 13 结尾的账号，"
                                    "-i 013 选择学号以 013 结尾的账号（与 -a 互斥）")
parser.add_argument("-o", "--output", type=str,
                    default=os.path.join(os.path.expanduser("~"), "Desktop"),
                    help="截图保存目录（默认：桌面）")
parser.add_argument("-m", "--manage-account", action="store_true", help="进入账号管理菜单")
args = parser.parse_args()

""" Logger 配置 """

class ColoredFormatter(logging.Formatter):
    """ 带颜色的日志格式化器 """
    RESET = ANSI_RESET
    TIME_COLOR = ANSI_CYAN
    LEVEL_COLORS = {
        logging.DEBUG: ANSI_BLUE,  # 蓝色
        logging.INFO: ANSI_GREEN,  # 绿色
        logging.WARNING: ANSI_YELLOW,  # 黄色
        logging.ERROR: ANSI_RED,  # 红色
        logging.CRITICAL: "\033[41m",  # 红色背景
    }

    def format(self, record):
        message = record.getMessage()
        time_str = self.formatTime(record, self.datefmt)
        if not USE_COLOR:
            return f"{record.levelname} - {time_str}: {message}"
        # 获取日志级别对应的颜色
        level_color = self.LEVEL_COLORS.get(record.levelno, self.RESET)
        colored_time = f"{self.TIME_COLOR}{time_str}{self.RESET}"
        colored_level = f"{level_color}{record.levelname}{self.RESET}"
        return f"{colored_level} - {colored_time}: {message}"
logger=logging.getLogger("MkuCheckInScript")
logger.setLevel(logging.DEBUG if args.debug else logging.INFO)
logging_handler=logging.StreamHandler(sys.stdout)
logging_handler.setFormatter(ColoredFormatter())
logger.addHandler(logging_handler)

""" Session 配置 """

def response_hook(response: Response,*args,**kwargs):
    lines = response.text.splitlines()
    if len(lines) > 12:
        response_text = '\n'.join(lines[:12]) + f"\n<< more {len(lines) - 12} lines >>"
    else:
        response_text = '\n'.join(lines)
    logger.debug(f"Response from {response.url} [{response.status_code}] {response_text}")

def create_session() -> requests.Session:
    """为每个账号创建独立 Session，避免多账号之间互相污染登录态"""
    session = requests.Session()
    session.headers.update({
        # "sec-ch-ua": '"Chromium";v="142", "Microsoft Edge";v="142", "Not_A Brand";v="99"',
        # "sec-ch-ua-mobile": "?0",
        # "sec-ch-ua-platform": "Windows",
        # "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0"
    })
    session.verify = True
    session.hooks["response"] = [response_hook]
    return session

""" 账号管理交互 """

def get_choose(msg: str):
    while True:
        inp=input(f"{style(msg, ANSI_BOLD)} (Y/n): ")
        if inp.lower()=='y' or inp=='':
            return True
        elif inp.lower()=='n':
            return False
        else:
            continue

def load_accounts() -> list[dict]:
    """从 accounts.json 加载账号列表"""
    config_path = Path(__file__).parent / "accounts.json"
    if not config_path.exists():
        # 首次运行时创建示例配置
        example_config = {
            "accounts": [
                {
                    "name": "示例用户",
                    "username": "your_username",
                    "password": "your_password"
                }
            ]
        }
        with open(config_path, 'w', encoding='utf-8') as f:
            json.dump(example_config, f, ensure_ascii=False, indent=2)
        print(muted_text(f"已创建配置文件: {config_path}"))
        print(warning_text("请编辑 accounts.json 添加你的账号信息后重新运行"))
        sys.exit(0)
    with open(config_path, 'r', encoding='utf-8') as f:
        return json.load(f)["accounts"]

def select_accounts(accounts: list[dict]) -> list[dict]:
    """显示账号列表，让用户选择（支持多选）"""
    print()
    print(style("请选择要打卡的账号：", ANSI_BOLD, ANSI_CYAN))
    for i, acc in enumerate(accounts, 1):
        print(f"  {i}. {format_account(acc)}")

    while True:
        try:
            user_input = input("输入序号（多个账号用空格分隔）: ").strip()

            # 检查空输入
            if not user_input:
                print(error_text("输入不能为空，请重新输入"))
                continue

            # 分割输入并转换为整数
            choices = user_input.split()
            selected_indices = []

            for choice_str in choices:
                try:
                    choice = int(choice_str)
                    if 1 <= choice <= len(accounts):
                        selected_indices.append(choice)
                    else:
                        print(error_text(f"序号 {choice} 超出范围（1-{len(accounts)}），请重新输入"))
                        selected_indices = []
                        break
                except ValueError:
                    print(error_text(f"输入格式错误：'{choice_str}' 不是有效的数字，请重新输入"))
                    selected_indices = []
                    break

            # 如果所有输入都有效
            if selected_indices:
                # 去重并保持顺序
                unique_indices = list(dict.fromkeys(selected_indices))
                selected_accounts = [accounts[i - 1] for i in unique_indices]

                # 显示已选择的账号
                print(f"\n{style('已选择', ANSI_BOLD, ANSI_CYAN)} "
                      f"{style(str(len(selected_accounts)), ANSI_BOLD, ANSI_YELLOW)} 个账号：")
                for acc in selected_accounts:
                    print(f"  - {format_account(acc)}")

                return selected_accounts

        except Exception as e:
            print(error_text(f"发生错误：{e}，请重新输入"))

def select_accounts_by_indices(accounts: list[dict], indices: list[int]) -> list[dict]:
    """根据命令行传入的序号选择账号，支持去重并保持输入顺序"""
    if not indices:
        print(error_text("账号序号不能为空"))
        sys.exit(1)

    invalid_indices = [i for i in indices if i < 1 or i > len(accounts)]
    if invalid_indices:
        invalid_text = " ".join(str(i) for i in invalid_indices)
        print(error_text(f"账号序号超出范围: {invalid_text}，有效范围为 1-{len(accounts)}"))
        sys.exit(1)

    unique_indices = list(dict.fromkeys(indices))
    selected_accounts = [accounts[i - 1] for i in unique_indices]

    print(f"\n{style('已通过启动参数选择', ANSI_BOLD, ANSI_CYAN)} "
          f"{style(str(len(selected_accounts)), ANSI_BOLD, ANSI_YELLOW)} 个账号：")
    for index, acc in zip(unique_indices, selected_accounts):
        print(f"  {index}. {format_account(acc)}")

    return selected_accounts

def select_accounts_by_id_suffix(accounts: list[dict], suffixes: list[str]) -> list[dict]:
    """
    根据学号末尾若干位选择账号

    Args:
        accounts: 账号列表
        suffixes: 学号后缀列表，例如 ["13"] 匹配学号以 13 结尾的账号，
                  ["013"] 匹配学号以 013 结尾的账号（前导 0 有意义）

    Returns:
        选中的账号列表（按命令行后缀顺序去重）
    """
    if not suffixes:
        print(error_text("学号后缀不能为空"))
        sys.exit(1)

    # 校验并去重后缀
    unique_suffixes = []
    for raw_suffix in suffixes:
        suffix = str(raw_suffix).strip()
        if not suffix.isdigit():
            print(error_text(f"学号后缀必须是数字：'{raw_suffix}'"))
            sys.exit(1)
        if suffix not in unique_suffixes:
            unique_suffixes.append(suffix)

    selected_indices = []
    has_error = False
    for suffix in unique_suffixes:
        matched = [
            (index, acc) for index, acc in enumerate(accounts, 1)
            if str(acc.get("username", "")).strip().endswith(suffix)
        ]

        if not matched:
            print(error_text(f"没有学号以 {suffix} 结尾的账号"))
            has_error = True
            continue

        # 命中多个账号时拒绝执行，避免默认流程给非预期账号打卡
        if len(matched) > 1:
            print(error_text(
                f"学号后缀 {suffix} 匹配到 {len(matched)} 个账号，"
                f"请使用更长的后缀，或用 -a 指定账号序号："
            ))
            for index, acc in matched:
                print(f"  {index}. {format_account(acc)}")
            has_error = True
            continue

        index, _ = matched[0]
        if index not in selected_indices:
            selected_indices.append(index)

    if has_error:
        sys.exit(1)

    if not selected_indices:
        print(error_text("没有选中任何账号"))
        sys.exit(1)

    selected_accounts = [accounts[index - 1] for index in selected_indices]

    print(f"\n{style('已通过学号后缀选择', ANSI_BOLD, ANSI_CYAN)} "
          f"{style(str(len(selected_accounts)), ANSI_BOLD, ANSI_YELLOW)} 个账号：")
    for index, acc in zip(selected_indices, selected_accounts):
        print(f"  {index}. {format_account(acc)}")

    return selected_accounts

def validate_account_data(name: str, username: str, password: str) -> tuple[bool, str]:
    """
    验证账号数据完整性

    Args:
        name: 显示名称
        username: 用户名（学号）
        password: 密码

    Returns:
        (is_valid, error_message): 验证结果和错误信息
    """
    # 检查显示名称
    if not name or not name.strip():
        return False, "显示名称不能为空"

    # 检查用户名
    if not username or not username.strip():
        return False, "用户名不能为空"

    # 检查密码（不去除空格，密码可能包含空格）
    if not password:
        return False, "密码不能为空"

    return True, ""

def check_duplicate(accounts: list[dict], name: str, username: str,
                   exclude_index: int = -1) -> tuple[bool, str]:
    """
    检查 name 和 username 是否重复

    Args:
        accounts: 账号列表
        name: 要检查的显示名称
        username: 要检查的用户名
        exclude_index: 编辑时排除当前账号的索引（-1 表示不排除）

    Returns:
        (has_duplicate, duplicate_info): 是否重复及重复信息
    """
    name_lower = name.strip().lower()
    username_lower = username.strip().lower()

    for i, acc in enumerate(accounts):
        # 编辑模式下排除当前账号
        if i == exclude_index:
            continue

        # 检查 name 重复（不区分大小写）
        if acc['name'].strip().lower() == name_lower:
            return True, f"显示名称 '{name.strip()}' 已存在"

        # 检查 username 重复（不区分大小写）
        if acc['username'].strip().lower() == username_lower:
            return True, f"用户名 '{username.strip()}' 已存在"

    return False, ""

def save_accounts(accounts: list[dict]) -> bool:
    """
    保存账号列表到 accounts.json

    Args:
        accounts: 账号列表

    Returns:
        是否保存成功
    """
    config_path = Path(__file__).parent / "accounts.json"
    try:
        config_data = {"accounts": accounts}
        with open(config_path, 'w', encoding='utf-8') as f:
            json.dump(config_data, f, ensure_ascii=False, indent=2)
        return True
    except IOError as e:
        print(error_text(f"保存失败: {e}"))
        return False
    except Exception as e:
        print(error_text(f"未知错误: {e}"))
        return False

def add_account_interactive():
    """交互式添加账号"""
    print_banner("添加新账号")

    # 加载现有账号
    config_path = Path(__file__).parent / "accounts.json"
    if config_path.exists():
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                accounts = json.load(f)["accounts"]
        except Exception as e:
            print(error_text(f"读取配置文件失败: {e}"))
            return
    else:
        accounts = []

    # 输入账号信息
    while True:
        name = input("请输入显示名称: ").strip()
        username = input("请输入用户名（学号）: ").strip()
        password = input("请输入密码: ")

        # 验证数据完整性
        is_valid, error_msg = validate_account_data(name, username, password)
        if not is_valid:
            print(error_text(f"✗ {error_msg}"))
            retry = input("是否重新输入？(Y/n): ")
            if retry.lower() == 'n':
                print(muted_text("已取消添加账号"))
                return
            continue

        # 检查重复
        has_duplicate, duplicate_msg = check_duplicate(accounts, name, username)
        if has_duplicate:
            print(error_text(f"✗ {duplicate_msg}"))
            retry = input("是否重新输入？(Y/n): ")
            if retry.lower() == 'n':
                print(muted_text("已取消添加账号"))
                return
            continue

        # 添加账号
        new_account = {
            "name": name,
            "username": username,
            "password": password
        }
        accounts.append(new_account)

        # 保存到文件
        if save_accounts(accounts):
            print(f"\n{success_text('✓ 账号添加成功！')}")
            print(f"  姓名: {format_name(name)}")
            print(f"  用户名: {format_username(username)}")
        else:
            print(error_text("✗ 保存失败，请检查文件权限"))

        break

def delete_account_interactive():
    """交互式删除账号"""
    print_banner("删除账号")

    # 加载账号列表
    try:
        accounts = load_accounts()
    except SystemExit:
        return

    if not accounts:
        print(warning_text("暂无账号"))
        return

    # 显示账号列表
    print(style("当前账号列表：", ANSI_BOLD, ANSI_CYAN))
    for i, acc in enumerate(accounts, 1):
        print(f"  {i}. {format_account(acc)}")

    # 选择要删除的账号
    while True:
        try:
            choice = input("\n请输入要删除的账号序号（输入 0 取消）: ")
            choice_num = int(choice)

            if choice_num == 0:
                print(muted_text("已取消删除"))
                return

            if 1 <= choice_num <= len(accounts):
                selected_account = accounts[choice_num - 1]
                break

            print(error_text(f"请输入 1-{len(accounts)} 之间的数字"))
        except ValueError:
            print(error_text("请输入有效的数字"))

    # 二次确认
    print(f"\n{style('确认删除以下账号？', ANSI_BOLD, ANSI_YELLOW)}")
    print(f"  姓名: {format_name(selected_account['name'])}")
    print(f"  用户名: {format_username(selected_account['username'])}")

    if not get_choose("确认删除"):
        print(muted_text("已取消删除"))
        return

    # 删除账号
    accounts.pop(choice_num - 1)

    # 保存到文件
    if save_accounts(accounts):
        print(f"\n{success_text('✓ 账号已删除')}")
    else:
        print(error_text("✗ 保存失败，请检查文件权限"))

def edit_account_interactive():
    """交互式编辑账号"""
    print_banner("编辑账号")

    # 加载账号列表
    try:
        accounts = load_accounts()
    except SystemExit:
        return

    if not accounts:
        print(warning_text("暂无账号"))
        return

    # 显示账号列表
    print(style("当前账号列表：", ANSI_BOLD, ANSI_CYAN))
    for i, acc in enumerate(accounts, 1):
        print(f"  {i}. {format_account(acc)}")

    # 选择要编辑的账号
    while True:
        try:
            choice = input("\n请输入要编辑的账号序号（输入 0 取消）: ")
            choice_num = int(choice)

            if choice_num == 0:
                print(muted_text("已取消编辑"))
                return

            if 1 <= choice_num <= len(accounts):
                selected_index = choice_num - 1
                selected_account = accounts[selected_index]
                break

            print(error_text(f"请输入 1-{len(accounts)} 之间的数字"))
        except ValueError:
            print(error_text("请输入有效的数字"))

    # 显示当前信息
    print(f"\n{style('当前信息：', ANSI_BOLD, ANSI_CYAN)}")
    print(f"  姓名: {format_name(selected_account['name'])}")
    print(f"  用户名: {format_username(selected_account['username'])}")
    print(f"  密码: {'*' * 6}")

    # 输入新信息
    while True:
        print(f"\n{style('请输入新信息（回车保持不变）：', ANSI_BOLD, ANSI_CYAN)}")
        new_name = input(f"显示名称 [{selected_account['name']}]: ").strip()
        new_username = input(f"用户名 [{selected_account['username']}]: ").strip()
        new_password = input(f"密码 [保持不变]: ")

        # 使用原值或新值
        final_name = new_name if new_name else selected_account['name']
        final_username = new_username if new_username else selected_account['username']
        final_password = new_password if new_password else selected_account['password']

        # 验证数据完整性
        is_valid, error_msg = validate_account_data(final_name, final_username, final_password)
        if not is_valid:
            print(error_text(f"✗ {error_msg}"))
            retry = input("是否重新输入？(Y/n): ")
            if retry.lower() == 'n':
                print(muted_text("已取消编辑"))
                return
            continue

        # 检查重复（排除当前账号）
        has_duplicate, duplicate_msg = check_duplicate(accounts, final_name, final_username, selected_index)
        if has_duplicate:
            print(error_text(f"✗ {duplicate_msg}"))
            retry = input("是否重新输入？(Y/n): ")
            if retry.lower() == 'n':
                print(muted_text("已取消编辑"))
                return
            continue

        # 更新账号信息
        accounts[selected_index] = {
            "name": final_name,
            "username": final_username,
            "password": final_password
        }

        # 保存到文件
        if save_accounts(accounts):
            print(f"\n{success_text('✓ 账号信息已更新')}")
        else:
            print(error_text("✗ 保存失败，请检查文件权限"))

        break

def list_accounts_formatted():
    """格式化列出所有账号"""
    print_banner("账号列表")

    # 加载账号列表
    try:
        accounts = load_accounts()
    except SystemExit:
        return

    if not accounts:
        print(warning_text("暂无账号"))
        return

    # 表头
    number_width, name_width, username_width, password_width = 6, 12, 18, 10
    header = (
        pad_text("序号", number_width)
        + pad_text("姓名", name_width)
        + pad_text("用户名", username_width)
        + pad_text("密码", password_width)
    )
    print(style(header, ANSI_BOLD))
    print(muted_text("-" * (number_width + name_width + username_width + password_width)))

    # 账号列表
    for i, acc in enumerate(accounts, 1):
        name = acc['name']
        username = acc['username']
        username_cell = format_username(username) + " " * max(0, username_width - display_width(username))
        print(
            muted_text(pad_text(i, number_width))
            + style(pad_text(name, name_width), ANSI_BOLD, ANSI_BRIGHT_CYAN)
            + username_cell
            + muted_text(pad_text("*" * 6, password_width))
        )

    print(muted_text(f"\n共 {len(accounts)} 个账号"))

def manage_account_menu():
    """账号管理菜单"""
    while True:
        print_banner("账号管理菜单")
        print(f"{style('1', ANSI_BOLD, ANSI_YELLOW)}. 列出所有账号")
        print(f"{style('2', ANSI_BOLD, ANSI_YELLOW)}. 添加新账号")
        print(f"{style('3', ANSI_BOLD, ANSI_YELLOW)}. 编辑账号")
        print(f"{style('4', ANSI_BOLD, ANSI_YELLOW)}. 删除账号")
        print(f"{style('0', ANSI_BOLD, ANSI_YELLOW)}. 返回/退出")
        print(muted_text("=" * 50))

        choice = input("\n请选择操作: ").strip()

        if choice == '1':
            list_accounts_formatted()
        elif choice == '2':
            add_account_interactive()
        elif choice == '3':
            edit_account_interactive()
        elif choice == '4':
            delete_account_interactive()
        elif choice == '0':
            print(muted_text("退出账号管理"))
            break
        else:
            print(error_text("无效的选择，请输入 0-4"))

""" 登录相关 """

def encrypt_password(password: str) -> str:
    """使用 RSA 加密密码"""
    # RSA 公钥（用于密码加密）
    rsa_key="""-----BEGIN PUBLIC KEY-----
    MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2g9Mhv3s+exdz7iV+M/oUheb8Tz3CCtMjXUBOmLxHzjEG6V0DcZGyNIwuIcPJeavRzdC+Hs01SneJ/5AZHQQVg66+vBdjBqahsv2Ibts9t6OOdg8YaVE8te26AQR3ISLxzERf62gEmO6Zgkl45unvt3BM4uy+60HXmuFC8i/jhKJW1Ax8gZddnjFs5Yx2fwHqx+8YTqd8kN3ovZaHSfwp31ioJwoYyPxZRlRDq0J+p3uQs/A8BcZm5yqPwWMCL18fleChin9Z3VX1VZfURYLnFHgpCqKWraU0z4WncB3MS9QEF+kYucCT+e9kpsrUhBlmpz1BZKjX/bI3qVcJw1CnQIDAQAB
    -----END PUBLIC KEY-----"""
    rsa_public_key=RSA.import_key(rsa_key)
    cipher_rsa=PKCS1_v1_5.new(rsa_public_key)
    encrypted_password_byte=cipher_rsa.encrypt(password.encode('utf-8'))
    return "__RSA__"+base64.b64encode(encrypted_password_byte).decode('utf-8')

def take_screenshot(session: requests.Session, name: str = "none", output_dir: str = ".") -> str | None:
    """
    使用 Playwright 截取打卡记录页面截图

    Args:
        name: 截图所属账号的名字
        output_dir: 截图保存目录
    Returns:
        截图文件路径，失败返回 None
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    screenshot_path = os.path.join(output_dir, f"screenshot_{name}_{timestamp}.png")

    # 转换 cookies 为 Playwright 格式
    playwright_cookies = []
    for cookie in session.cookies:
        pw_cookie = {
            "name": cookie.name,
            "value": cookie.value,
            "domain": cookie.domain if cookie.domain else ".mku.edu.cn",
            "path": cookie.path if cookie.path else "/",
        }
        if cookie.expires:
            pw_cookie["expires"] = cookie.expires
        if cookie.secure:
            pw_cookie["secure"] = True
        playwright_cookies.append(pw_cookie)
    logger.debug(f"Playwright cookies: {playwright_cookies}")

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(**p.devices["Pixel 7"])
            context.add_cookies(playwright_cookies)

            page = context.new_page()
            page.goto(
                "https://xgyd.mku.edu.cn/acmc-weichat/wxapp/swkjjksb/mrdk_index.do",
                wait_until="networkidle"
            )
            page.wait_for_timeout(1000)  # 等待渲染完成
            page.screenshot(path=screenshot_path, full_page=True)

            context.close()
            browser.close()

            print(success_text(f"✓ 截图已保存: {screenshot_path}"))
            return screenshot_path

    except Exception as e:
        logger.error(f"截图失败: {e}")
        return None

def check_in(session: requests.Session):
    # 获取打卡需要的xsid
    print("获取 xsid...")
    resp_mrdk_edit=session.get("https://xgyd.mku.edu.cn/acmc-weichat/wxapp/swkjjksb/mrdk_edit")
    resp_mrdk_edit_html=resp_mrdk_edit.text
    xsid=re.search(
        r'id="xsid" value="([^"]+)"',resp_mrdk_edit_html
    ).group(1)
    print(f"获取到 xsid: {xsid}")
    sbrq=date.today().strftime('%Y-%m-%d') # 今天日期
    form_data={
        "id": "",                       # 打卡记录ID，初始为空
        "xsid": xsid,                   # 学生ID
        "jd": 118.47673,                # 经度，本次打卡的地理位置经度坐标
        "wd": 25.03694,                 # 纬度，本次打卡的地理位置纬度坐标
        "dqszd": 350583,                # 当前所在地区代码，6位行政区划代码
        "drsfzxid": 1,                  # 当日是否在校ID，1表示"是"，0可能表示"否"
        "sbrq": sbrq,                   # 上报日期，为 %Y-%m-%d 格式日期
        "dqszdmc": "福建省泉州市南安市",     # 当前所在地区名称，中文地名
        "tw": 36.5,                     # 体温，单位摄氏度
        "dqszdxxdz": "康美校区",          # 当前所在地详细地址，如具体校区
        "ycms": "",                     # 异常描述，空字符串表示无异常情况
        "twid": 1,                      # 体温状态ID，1可能表示"正常"或"无异常"
        "jzkid": 1                      # 健康状态ID，1可能表示"正常"或"健康"
    }
    logger.debug(f"form_data = {form_data}")
    print(f"今天日期：{sbrq}")
    resp_mrdk_save=session.post("https://xgyd.mku.edu.cn/acmc-weichat/wxapp/swkjjksb/mrdk_save.do",
                                data=form_data)
    resp_mrdk_save_data=resp_mrdk_save.json()
    if resp_mrdk_save_data["ret"] == "ok":
        print(success_text("✓ 打卡成功"))
    elif resp_mrdk_save_data["ret"] == "more":
        print(warning_text("重复打卡，今日已打卡"))
    else:
        print(error_text(f"打卡接口返回未知结果：ret == {resp_mrdk_save_data['ret']}"))

""" 处理单个账号的打卡和截图 """

def process_account(account: dict, args) -> bool:
    """
    处理单个账号的打卡和/或截图操作

    参数：
        account: 账号字典，包含 'name', 'username', 'password'
        args: 命令行参数对象

    返回：
        bool: 处理成功返回 True，失败返回 False
    """
    session = None
    try:
        session = create_session()
        username = account["username"]
        password_encoded = encrypt_password(account["password"])
        print(f"\n已选择账号: {format_account(account)}")

        """ 验证手机 """

        print("检测是否需要双因素验证... ",end='')
        resp_mfa_detect=session.post("https://cas.mku.edu.cn/cas/mfa/detect",
                                     data={
                                          'username': username,
                                          'password': password_encoded
                                      },
                                     headers={
                                          "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"
                                      })
        resp_mfa_detect_data=resp_mfa_detect.json()
        print(warning_text("是") if resp_mfa_detect_data["data"]["need"] else success_text("否"))

        # 如果需要手机验证码验证
        if resp_mfa_detect_data["data"]["need"]:
            resp_securephone=session.get("https://cas.mku.edu.cn/cas/mfa/initByType/securephone",
                                         params={
                            "state": resp_mfa_detect_data["data"]["state"]
                        })
            resp_securephone_json=resp_securephone.json()
            gid=resp_securephone_json["data"]["gid"]
            phone_number=resp_securephone_json["data"]["securePhone"]
            is_want_to_send=get_choose(f"登录需要向 {phone_number} 发送短信验证码，是否继续？")
            if not is_want_to_send:
                print(warning_text("用户取消发送验证码，跳过此账号"))
                return False
            print(muted_text("正在发送验证码..."))
            resp_securephone_send=session.post("https://cas.mku.edu.cn/attest/api/guard/securephone/send",
                                               json={
                                                   "gid":gid
                                               })
            while True:
                verify_code=input("输入收到的验证码：")
                resp_securephone_valid=session.post("https://cas.mku.edu.cn/attest/api/guard/securephone/valid",
                                                    json={
                                                        "code":verify_code,
                                                        "gid":gid
                                                    })
                resp_securephone_valid_status=resp_securephone_valid.json()["data"]["status"]
                if resp_securephone_valid_status==3:
                    print(error_text("短信验证失败"))
                    continue
                elif resp_securephone_valid_status==2:
                    print(success_text("短信验证成功"))
                    break
                else:
                    print(error_text(f"未知错误，status == {resp_securephone_valid_status}"))
                    continue

        """ 登录 """

        print("登录 CAS...")
        # 获取表单execution字段
        resp_web_page=session.get("https://cas.mku.edu.cn/cas/login")
        resp_web_page_html=resp_web_page.text
        try:
            execution = re.search(
                          r'name="execution" value="([^"]+)"', resp_web_page_html
                      ).group(1)
        except AttributeError:
            logger.error(f"无法从登录页面提取 execution，当前页面 URL: {resp_web_page.url}")
            return False

        # 登录
        resp_login=session.post("https://cas.mku.edu.cn/cas/login",
                                data={
                                    "username": username,
                                    "password": password_encoded,
                                    "captcha": "",
                                    "currentMenu": "1",
                                    "failN": "-1",
                                    "mfaState": resp_mfa_detect_data["data"]["state"],
                                    "execution": execution,
                                    "_eventId": "submit",
                                    "geolocation": "",
                                    "fpVisitorId": "",
                                    "submit1": "Login1"
                                },
                                headers={
                                    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"
                                })
        resp_login_status_code=resp_login.status_code
        if not resp_login_status_code == 200:
            print(error_text(f"登录失败，status_code=={resp_login_status_code}"))
            if resp_login_status_code == 401:
                print(warning_text("原因：用户名或密码错误"))
            return False

        # 用户认证，让CAS系统自己带ticket进行302跳转到service指定服务（打卡服务）
        print("登录学工系统...")
        resp_mrdk_index=session.post("https://xgyd.mku.edu.cn/acmc-weichat/wxapp/swkjjksb/mrdk_index.do",
                                     allow_redirects=True)

        print(f'获取到 JSESSIONID: {session.cookies.get("JSESSIONID",domain="xgyd.mku.edu.cn")}')

        """ 开始打卡 """

        if not args.only_screenshot:
            # 检查是否要打卡
            pattern=r'<div[^>]*foot_btn[^>]*>(.*?)</div>'
            dk_text=re.search(pattern,resp_mrdk_index.text).group(1)
            if dk_text == '上报':
                print(warning_text("发现今日未打卡，准备打卡"))
                # 打卡
                check_in(session)
            else:
                print(success_text("无需打卡，因为已经打卡完毕"))
        else:
            print(muted_text("已跳过打卡步骤"))

        if not args.only_checkin:
            print("正在截取打卡记录页面...")
            take_screenshot(session, name=account['name'], output_dir=args.output)
        else:
            print(muted_text("已跳过截图步骤"))

        return True

    except Exception as e:
        print(error_text(f"处理账号时发生错误：{e}"))
        logger.exception("处理账号时发生异常")
        return False
    finally:
        if session is not None:
            session.close()

""" 主函数 """

def main():
    # 检查是否为账号管理模式
    if args.manage_account:
        manage_account_menu()
        return

    # 加载并选择账号（支持多选）
    accounts = load_accounts()
    if args.id_suffix:
        selected_accounts = select_accounts_by_id_suffix(accounts, args.id_suffix)
    elif args.accounts:
        selected_accounts = select_accounts_by_indices(accounts, args.accounts)
    else:
        selected_accounts = select_accounts(accounts)

    # 显示将要处理的账号数量
    print(f"\n将为 {style(str(len(selected_accounts)), ANSI_BOLD, ANSI_YELLOW)} 个账号执行操作\n")

    # -p/--prompt：选中账号后先整批询问确认，不直接打卡
    if args.prompt and not args.only_screenshot:
        today_str = date.today().strftime('%Y-%m-%d')
        if not get_choose(f"今天日期：{today_str}\n确认对以上 {len(selected_accounts)} 个账号执行打卡？"):
            print(muted_text("用户取消打卡，结束程序"))
            sys.exit(0)

    # 批量处理账号
    results = []
    for idx, account in enumerate(selected_accounts, 1):
        print_banner(f"正在处理第 {idx}/{len(selected_accounts)} 个账号: {format_name(account['name'])}")

        # 处理单个账号
        success = process_account(account, args)
        results.append({
            'name': account['name'],
            'username': account['username'],
            'success': success
        })


    # 打印汇总结果
    print_banner("处理完成！汇总结果：")
    for result in results:
        status = success_text("✓ 成功") if result['success'] else error_text("✗ 失败")
        print(f"{status} - {format_account(result)}")


if __name__ == "__main__":
    main()
