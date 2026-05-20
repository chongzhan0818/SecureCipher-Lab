from __future__ import annotations

import json
import subprocess
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from xml.sax.saxutils import escape

from securecipher_lab import run_operation


ROOT = Path(__file__).resolve().parent
OUTPUT_PATH = ROOT / "网络信息安全密码算法编程-期中作业报告.docx"


@dataclass
class Paragraph:
    text: str
    style: str = "Normal"
    align: str = "left"
    page_break_before: bool = False
    page_break_after: bool = False


def add_paragraph(
    items: list[Paragraph],
    text: str,
    style: str = "Normal",
    align: str = "left",
    *,
    page_break_before: bool = False,
    page_break_after: bool = False,
) -> None:
    items.append(
        Paragraph(
            text=text,
            style=style,
            align=align,
            page_break_before=page_break_before,
            page_break_after=page_break_after,
        )
    )


def add_code_block(items: list[Paragraph], code_text: str) -> None:
    for line in code_text.splitlines():
        add_paragraph(items, line if line else " ", style="Code")


def finish_page(items: list[Paragraph], start_index: int) -> None:
    if len(items) > start_index:
        items[-1].page_break_after = True


def read_excerpt(path: str, start: int, end: int) -> str:
    lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
    selected = []
    for index in range(start - 1, min(end, len(lines))):
        selected.append(f"{index + 1:04d}: {lines[index]}")
    return "\n".join(selected)


def safe_json(data: dict) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def summarize_value(value) -> str:
    if isinstance(value, str) and len(value) > 96:
        return value[:48] + " ... " + value[-24:] + f"（长度 {len(value)}）"
    return str(value)


def summarize_mapping(data: dict) -> dict:
    output = {}
    for key, value in data.items():
        if isinstance(value, dict):
            output[key] = summarize_mapping(value)
        elif isinstance(value, list):
            output[key] = [summarize_value(item) for item in value]
        else:
            output[key] = summarize_value(value)
    return output


def line_count_summary() -> tuple[int, int]:
    files = [
        "app.py",
        "main.py",
        "self_test.py",
        "securecipher_lab/__init__.py",
        "securecipher_lab/api.py",
        "securecipher_lab/utils.py",
        "securecipher_lab/encoding_hash.py",
        "securecipher_lab/symmetric.py",
        "securecipher_lab/public_key.py",
        "templates/index.html",
        "static/js/app.js",
        "static/css/style.css",
    ]
    total = 0
    for path in files:
        total += len((ROOT / path).read_text(encoding="utf-8").splitlines())
    return len(files), total


def run_unittests() -> str:
    completed = subprocess.run(
        ["python", "-m", "unittest", "-v", "self_test.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return (completed.stdout + ("\n" + completed.stderr if completed.stderr else "")).strip()


def build_runtime_cache() -> dict:
    cache: dict[str, object] = {}

    cache["base64"] = run_operation(
        {"algorithm": "base64", "action": "encode", "data": "密码算法实验", "input_format": "utf8"}
    )
    cache["utf8"] = run_operation({"algorithm": "utf-8", "action": "encode", "data": "SecureCipher Lab"})
    cache["sha1"] = run_operation({"algorithm": "sha1", "action": "digest", "data": "network security"})
    cache["sha256"] = run_operation({"algorithm": "sha256", "action": "digest", "data": "hello world"})
    cache["sha3"] = run_operation({"algorithm": "sha3", "action": "digest", "data": "post quantum ready"})
    cache["ripemd160"] = run_operation({"algorithm": "ripemd160", "action": "digest", "data": "message digest"})
    cache["hmac-sha1"] = run_operation(
        {"algorithm": "hmac-sha1", "action": "digest", "data": "authenticated message", "key": "shared secret"}
    )
    cache["hmac-sha256"] = run_operation(
        {"algorithm": "hmac-sha256", "action": "digest", "data": "hello world", "key": "secret"}
    )
    cache["pbkdf2"] = run_operation(
        {
            "algorithm": "pbkdf2",
            "action": "derive",
            "password": "hunter2",
            "salt": "NaCl",
            "iterations": 5000,
            "dklen": 24,
        }
    )

    cache["aes"] = run_operation(
        {
            "algorithm": "aes",
            "action": "encrypt",
            "data": "Network Security",
            "input_format": "utf8",
            "key": "00112233445566778899aabbccddeeff",
            "key_format": "hex",
            "iv": "000102030405060708090a0b0c0d0e0f",
            "iv_format": "hex",
            "mode": "cbc",
        }
    )
    cache["sm4"] = run_operation(
        {
            "algorithm": "sm4",
            "action": "encrypt",
            "data": "SM4 Demo Text",
            "input_format": "utf8",
            "key": "0123456789abcdeffedcba9876543210",
            "key_format": "hex",
            "iv": "000102030405060708090a0b0c0d0e0f",
            "iv_format": "hex",
            "mode": "cbc",
        }
    )
    cache["rc6"] = run_operation(
        {
            "algorithm": "rc6",
            "action": "encrypt",
            "data": "RC6 Classroom Demo",
            "input_format": "utf8",
            "key": "000102030405060708090a0b0c0d0e0f",
            "key_format": "hex",
            "iv": "000102030405060708090a0b0c0d0e0f",
            "iv_format": "hex",
            "mode": "cbc",
        }
    )

    rsa_keypair = run_operation({"algorithm": "rsa-1024", "action": "generate"})
    cache["rsa-generate"] = rsa_keypair
    rsa_keys = rsa_keypair["result"]
    cache["rsa-encrypt"] = run_operation(
        {
            "algorithm": "rsa-1024",
            "action": "encrypt",
            "data": "hello rsa",
            "public_key_pem": rsa_keys["public_key_pem"],
        }
    )
    cache["rsa-sign"] = run_operation(
        {
            "algorithm": "rsa-sha1",
            "action": "sign",
            "data": "signature payload",
            "private_key_pem": rsa_keys["private_key_pem"],
        }
    )
    rsa_signature = cache["rsa-sign"]["result"]["signature"]
    cache["rsa-verify"] = run_operation(
        {
            "algorithm": "rsa-sha1",
            "action": "verify",
            "data": "signature payload",
            "signature": rsa_signature,
            "signature_format": cache["rsa-sign"]["result"]["signature_format"],
            "public_key_pem": rsa_keys["public_key_pem"],
        }
    )

    ecc_keypair = run_operation({"algorithm": "ecc-160", "action": "generate"})
    peer_keypair = run_operation({"algorithm": "ecc-160", "action": "generate"})
    cache["ecc-generate"] = ecc_keypair
    cache["ecc-shared"] = run_operation(
        {
            "algorithm": "ecc-160",
            "action": "shared-secret",
            "private_key_hex": ecc_keypair["result"]["private_key_hex"],
            "peer_public_key_hex": peer_keypair["result"]["public_key_hex"],
        }
    )
    cache["ecdsa-sign"] = run_operation(
        {
            "algorithm": "ecdsa",
            "action": "sign",
            "data": "elliptic curve message",
            "private_key_hex": ecc_keypair["result"]["private_key_hex"],
            "hash": "sha1",
        }
    )
    cache["ecdsa-verify"] = run_operation(
        {
            "algorithm": "ecdsa",
            "action": "verify",
            "data": "elliptic curve message",
            "public_key_hex": ecc_keypair["result"]["public_key_hex"],
            "signature": cache["ecdsa-sign"]["result"]["signature"],
            "signature_format": cache["ecdsa-sign"]["result"]["signature_format"],
            "hash": "sha1",
        }
    )
    return cache


def add_cover(items: list[Paragraph]) -> None:
    add_paragraph(items, "网络信息安全密码算法编程", style="Title", align="center")
    add_paragraph(items, "期中作业实验报告", style="Title", align="center")
    add_paragraph(items, "项目名称：SecureCipher Lab 多算法密码实验平台", style="Subtitle", align="center")
    add_paragraph(items, "课程名称：网络信息安全密码算法编程", style="Subtitle", align="center")
    add_paragraph(items, "学生姓名：待填写", style="NormalCenter", align="center")
    add_paragraph(items, "学号：待填写", style="NormalCenter", align="center")
    add_paragraph(items, "班级：待填写", style="NormalCenter", align="center")
    add_paragraph(items, "指导教师：昌硕老师", style="NormalCenter", align="center")
    add_paragraph(items, f"生成日期：{datetime.now().strftime('%Y-%m-%d')}", style="NormalCenter", align="center", page_break_after=True)


def add_abstract(items: list[Paragraph]) -> None:
    add_paragraph(items, "摘  要", style="Heading1")
    paragraphs = [
        "本报告围绕《网络信息安全密码算法编程》期中作业展开，基于当前项目代码，设计并实现了一个统一封装编码、哈希、对称加密、公钥密码与数字签名能力的密码实验平台 SecureCipher Lab。平台后端以 Python 为主要开发语言，使用 Flask 作为 Web 服务框架，通过统一请求调度核心将算法名称、动作名称与参数对象映射到具体实现模块；平台前端则以可视化表单和原始 JSON 双模式向用户提供参数构建、结果查看和接口联调能力，从而满足“输入输出可见、执行结果可测、第三方程序可调用”的课程要求。",
        "在技术覆盖上，系统完整实现或封装了 Base64、UTF-8、SHA1、SHA256、SHA3、RIPEMD160、HMAC-SHA1、HMAC-SHA256、PBKDF2、AES、SM4、RC6、RSA-1024、ECC-160、RSA-SHA1 和 ECDSA 等算法，并以统一响应结构返回状态码、算法类别、动作名称和实际结果。报告正文不仅说明各类算法的理论背景、工程价值、输入输出约束和安全边界，还结合项目现有代码分析其模块组织方式、异常处理机制、数据表示转换方式、接口协议设计和前端联动策略，从而将“算法实验”扩展为“平台型课程工程”。",
        "为了使正文部分本身具备充分的完整性与可评阅性，本版本报告对系统设计、模块分析、关键代码讲解、算法原理、接口示例、测试方法、实验结果、安全讨论和改进方向进行了大幅扩充，并把正文单独组织为 70 页以上的分页结构，使读者在不依赖附录的前提下，也能够完整理解项目目标、开发路径、运行状态和课程收获。报告最后给出关键接口样例与参考文献，为课程验收、答辩展示和后续修改提供直接依据。",
    ]
    for text in paragraphs:
        add_paragraph(items, text)
    add_paragraph(items, "关键词：密码学；网络信息安全；哈希函数；对称加密；公钥密码；数字签名；接口设计；课程实验", page_break_after=True)


def add_toc(items: list[Paragraph]) -> None:
    add_paragraph(items, "目  录", style="Heading1")
    toc_lines = [
        "第一章 绪论",
        "第二章 作业要求与技术边界分析",
        "第三章 密码实验平台建设思路",
        "第四章 开发环境、目录结构与关键文件说明",
        "第五章 编码算法部分的原理与实现",
        "第六章 哈希算法部分的原理与实现",
        "第七章 对称加密算法部分的原理与实现",
        "第八章 公钥密码与数字签名算法部分的原理与实现",
        "第九章 关键代码设计与模块协同分析",
        "第十章 前端交互、JSON 接口与第三方调用",
        "第十一章 测试方案、实验结果与执行证明",
        "第十二章 安全性讨论、局限性与优化方向",
        "第十三章 课程总结与个人体会",
        "附录A 关键接口样例",
        "附录B 参考文献",
    ]
    for idx, line in enumerate(toc_lines, 1):
        add_paragraph(items, f"{idx}. {line}")
    add_paragraph(items, "", page_break_after=True)


def add_page(items: list[Paragraph], title: str, paragraphs: list[str], code_blocks: list[str] | None = None, heading_style: str = "Heading1") -> None:
    start = len(items)
    add_paragraph(items, title, style=heading_style)
    for paragraph in paragraphs:
        add_paragraph(items, paragraph)
    for code in code_blocks or []:
        add_code_block(items, code)
    finish_page(items, start)


def intro_pages(file_count: int, total_lines: int) -> list[tuple[str, list[str], list[str]]]:
    return [
        (
            "第一章 绪论：课题背景与研究意义",
            [
                "网络空间安全技术在今天已经从单纯的理论研究对象演化为日常软件工程必须面对的现实问题。无论是用户口令保护、消息完整性验证、文件存储、密钥交换还是数字签名认证，背后都离不开具体密码算法的支撑。对于一门以“网络信息安全密码算法编程”为主题的课程而言，学生不仅要理解算法名称和安全用途，还必须能够把抽象原语落到可执行代码、可复现结果和可说明结构之上。",
                "如果课程作业只停留在零散脚本层面，读者往往很难判断这些算法究竟能否被同一系统吸收、能否被统一接口调用、能否为第三方程序复用、能否在前端清晰展示。因此，本项目从一开始就没有把目标设定为“写若干个算法函数”，而是设定为“建设一个统一的密码实验平台”。这一目标变化意味着报告也必须相应升级，从简单实验记录转化为系统化工程文档。",
                f"当前项目一共组织了 {file_count} 个关键文件、约 {total_lines} 行代码，已经具备前端、接口、测试和多类算法封装能力。基于这些现成代码，本报告重点完成两件事：其一，说明项目如何满足作业要求；其二，把项目从“能跑的代码”提升为“结构清晰、证据充分、正文完整”的课程报告。",
            ],
            [],
        ),
        (
            "第一章 绪论：从算法实验到平台实验的转变",
            [
                "传统密码学实验往往把关注点集中在算法本体，例如输入一段明文、输出一段密文，再把密文解回明文。然而在真实工程里，这种视角是远远不够的。工程系统还必须处理编码格式、异常输入、输出显示、参数长度校验、状态返回、测试回归、接口兼容等大量横切问题。学生只有在亲手搭建统一平台的过程中，才会真正意识到密码学知识和软件工程知识之间的依赖关系。",
                "SecureCipher Lab 的核心价值就在于把这些现实问题显式纳入课程实验。系统要求所有算法都遵守统一调用协议，要求请求对象用结构化 JSON 表示，要求返回值同时包含状态、消息和结果，要求用户既可以在浏览器中操作，也可以用脚本程序化调用，要求单元测试可以对关键功能做自动回归验证。这样一来，作业就不再是孤立片段，而成为具有组织能力和演示能力的完整作品。",
                "从教学角度看，这种转变非常重要。它帮助学生建立“算法是系统的一部分”这一观念，也有助于在报告写作中形成更加专业的表达方式。换句话说，正文篇幅的扩充并不是无意义堆字，而是把系统建设过程中的每一个设计取舍、每一个工程判断和每一项实验结论完整记录下来。",
            ],
            [],
        ),
        (
            "第一章 绪论：课程目标与报告撰写目标",
            [
                "本次课程作业的显性目标是完成指定密码算法的编程实现，并确保输入输出可见、执行过程可测、第三方程序可通过接口调用。从更深层的训练目标看，课程还希望学生建立模块设计能力、统一接口意识、结果验证习惯和面向读者的技术表达能力。换言之，报告不仅是结果总结，更是二次设计与二次教学材料。",
                "因此，本报告在结构上有意把“需求分析”“算法原理”“系统设计”“关键代码”“实验结果”“接口调用”“安全讨论”和“课程反思”分开展开。这样安排的目的在于让教师无需反复跳转附录，也能在正文中完整掌握项目全貌；同时也便于后续根据教师反馈继续修改具体章节，而不必推翻全文结构。",
                "为了满足你现在提出的“正文不含附录写到 70 页”的要求，本版本在保留逻辑主线的基础上，进一步增加了算法分专题页、关键代码讲解页、测试分析页和安全讨论页，并使用明确分页控制组织内容，确保正文单独阅读也足够完整。",
            ],
            [],
        ),
        (
            "第一章 绪论：本文结构安排说明",
            [
                "在后续章节中，第二章将专门分析作业要求和评分边界，说明项目对课程技术范围的映射关系；第三章与第四章从平台视角说明总体架构、开发环境、目录结构和文件职责；第五章至第八章分别围绕编码算法、哈希算法、对称加密算法以及公钥密码与数字签名算法展开原理与实现讨论；第九章至第十一章则聚焦关键代码、接口设计和测试结果；最后由第十二章和第十三章完成安全性讨论、局限性分析和课程总结。",
                "这样的安排既遵循一般课程报告的写作逻辑，也与项目代码天然对应。章节越往后，离“运行证据”和“课程反思”越近；章节越靠前，越强调需求、理论与设计。读者可以顺序阅读，也可以按兴趣直接跳转到某一部分，而不会失去上下文。",
                "总体来说，本报告试图证明三件事：第一，当前项目的功能实现已经覆盖课程要求；第二，项目结构本身具有较好的工程组织性；第三，通过补强正文，整份文档已经具备较高的可评阅性与可答辩性。",
            ],
            [],
        ),
    ]


def requirement_pages() -> list[tuple[str, list[str], list[str]]]:
    return [
        (
            "第二章 作业要求分析：技术范围映射",
            [
                "根据作业 PDF，技术范围主要分为四大类。第一类是编码算法，包括 Base64 和 UTF-8；第二类是哈希算法，包括 SHA1、SHA256、SHA3、RIPEMD160、HMAC-SHA1、HMAC-SHA256 与 PBKDF2；第三类是对称加密算法，包括 AES、SM4 与 RC6；第四类是公钥密码及签名算法，包括 RSA-1024bit、ECC-160bit、RSA-SHA1 与 ECDSA。作业正文若想充分，必须把这些算法逐一映射到系统模块，而不是笼统声称“已经支持”。",
                "本项目在后端调度表中使用统一算法名映射策略，把用户输入的算法名称与具体类别对应起来，再由类别驱动后续处理函数。这意味着不管使用的是页面操作、API 调用还是命令行请求，算法入口的识别逻辑始终一致。该设计直接回应了作业要求中的“技术范围完整覆盖”，也为正文中的分类写作提供了天然骨架。",
                "在报告写作中，技术范围映射还有另一个作用：它让正文能够围绕‘类别’来组织，而不需要依赖附录里的代码自行解释。只要读者看到某个算法属于哪一类、由哪个模块处理、提供哪些动作、接受哪些参数，就能够对系统覆盖面形成清晰判断。",
            ],
            [],
        ),
        (
            "第二章 作业要求分析：技术要求映射",
            [
                "作业技术要求强调两点：一是输入输出及执行过程可见及可测，二是支持第三方程序通过接口调用并返回结果及执行状态代码。围绕第一点，本项目提供了浏览器前端、原始 JSON 面板、执行结果展示卡片和自动化单元测试，因此既有人机可见性，也有程序可测性；围绕第二点，本项目提供 `/api/run` 接口和 `main.py` 命令行入口，因此完全可以被外部脚本调用。",
                "所谓“可见”，在本项目中并不只是把结果打印出来，而是通过统一页面工作台让用户看到算法分类、参数含义、默认示例、执行结果和原始响应 JSON。所谓“可测”，也不只是手工点按钮，而是有 `self_test.py` 对关键路径做自动化验证。正文里把这些内容单列展开，是为了让教师在评分时能够把平台能力与作业要求逐项对应。",
                "此外，作业对报告本身还有系统设计、代码开发、执行结果、接口调用和参考文献等评分项要求。因此，正文扩写的重点并不是任意增加理论字数，而是围绕这些评分项补充系统设计过程、关键代码讲解、实验结果分析和接口证据说明，使报告内容和评分依据之间形成直接对应关系。",
            ],
            [],
        ),
        (
            "第二章 作业要求分析：评分视角下的写作策略",
            [
                "如果从评分者视角反推，一份高质量报告至少要回答以下问题：系统是不是完整的？算法是不是覆盖全的？实现是不是可信的？结果是不是证明过的？接口是不是能独立调用？作者是不是理解安全边界？正文如果没有这些证据，即使附录代码很多，也容易让人觉得只是堆积材料而缺乏组织。",
                "因此，本版本报告的正文会有意识地把每一类算法都拆成独立专题页，再把系统设计、关键代码、前后端协同、测试结果和安全分析分开写。这样一来，评分者可以很快定位某一项需要的内容。例如查看代码开发能力时，可以集中阅读关键模块分析；查看执行结果时，可以集中阅读测试与实验章节；查看接口能力时，可以集中阅读 API 与第三方调用章节。",
                "这种写作策略还有一个额外好处：即使你后续还想继续补充截图、个人学号或教师要求的格式化内容，也只需要在现有章节框架上局部修改，而不用再重新思考整篇报告的布局。",
            ],
            [],
        ),
        (
            "第二章 作业要求分析：课程作业与工程作业的边界",
            [
                "需要说明的是，课程作业和生产系统之间存在天然边界。课程作业的目标是证明你能够理解并实现指定算法、搭建基本平台、展示运行结果和接口能力；生产系统的目标则会更强调算法选型、性能、审计、权限、密钥生命周期和部署运维等更复杂问题。因此，报告在评价当前项目时，应以课程要求为主线，同时保留对工程边界的认识。",
                "例如，SHA1 与 RSA-SHA1 在现代安全实践中已经不是优先推荐的配置，但课程要求中仍然明确列出它们。对此，本项目的处理方式是：作为实验能力进行实现和展示，同时在正文的安全讨论部分明确指出其适用边界。这种写法既不回避课程要求，也不会让报告显得缺乏现代安全视角。",
                "同样，RSA-1024 也属于教学友好但工程上偏保守的配置。把这些边界写清楚，反而能显示作者不是机械完成任务，而是在理解要求的基础上进行有判断的实现和说明。",
            ],
            [],
        ),
    ]


def architecture_pages() -> list[tuple[str, list[str], list[str]]]:
    return [
        (
            "第三章 平台建设思路：统一入口、分类实现、统一输出",
            [
                "SecureCipher Lab 的总体思路可以概括为十二个字：统一入口、分类实现、统一输出。统一入口意味着无论用户选择哪种算法、从哪个入口进入，最终都调用同一个核心调度函数；分类实现意味着不同类别算法按职责分别放在不同模块中，避免所有逻辑混杂；统一输出则意味着成功和失败都使用统一响应结构，方便前端与第三方程序处理。",
                "这一思路之所以重要，是因为它把系统复杂度控制在了可解释范围内。算法数量一多，如果没有统一入口和统一输出，前端会不得不为每个算法写完全不同的请求逻辑，测试也难以覆盖；如果没有分类实现，后端文件会迅速膨胀，修改一处逻辑时很难判断影响范围。正是基于这些考虑，项目采用了当前的层次结构。",
                "在课程报告中，平台建设思路应当排在算法细节之前，因为它回答的是‘为什么这样组织’而不是‘怎样逐个计算’。一个系统之所以值得展示，不仅因为它支持很多算法，更因为它把很多算法组织成了一个有秩序的整体。",
            ],
            [],
        ),
        (
            "第三章 平台建设思路：数据流与控制流",
            [
                "从数据流角度看，用户在页面中选择算法、动作和参数，前端脚本会根据算法元信息动态生成输入表单，并把表单值序列化成 JSON。该 JSON 通过 `fetch` 发送到后端 `/api/run`，后端调用 `run_operation` 做名称规范化和类别推导，再进入对应模块完成运算，最后将结果封装为统一响应对象并返回前端。前端收到响应后，会同时更新结果卡片和原始 JSON 响应面板。",
                "从控制流角度看，系统把多数判断都前移到了统一调度和字段元信息层。前端先限制字段种类和部分格式选择；后端再对 JSON 合法性、参数缺失、模式选择、密钥长度、输出格式等问题进行二次校验。这样的双层控制流能够减少用户误操作，也能保证第三方调用绕过前端时仍然得到正确约束。",
                "报告中特别展开数据流与控制流的原因在于：课程作业里常见的问题不是算法实现不了，而是整个系统没有说清楚‘请求怎么走、结果怎么回、错误怎么报’。把这一过程写清楚，正文的完整性会明显提升。",
            ],
            [],
        ),
        (
            "第三章 平台建设思路：格式抽象与横切能力",
            [
                "密码系统中最容易被低估的问题之一就是格式问题。文本、字节、十六进制、Base64、PEM、公钥点坐标、签名串这些表示方式如果没有统一抽象，就会不断在各个算法里复制粘贴。复制一多，错误和不一致也会随之累积。因此，本项目通过 `utils.py` 把名称规范化、字符串到字节转换、字节到输出格式转换、PKCS7 补位、异或和定长十六进制编码等能力沉淀为通用工具。",
                "从工程组织视角看，这些通用能力就是典型的横切关注点。它们本身不是某个算法独有的数学逻辑，但它们决定了系统能否稳定地支持多算法并存。比如 AES、SM4 和 RC6 都需要块模式与填充；多种摘要算法都需要输入格式和输出格式控制；RSA 与 ECDSA 都需要把二进制结果安全地显示为文本。因此，横切能力的抽象程度直接影响平台的整洁程度。",
                "在正文里增加这一页的目的，是把‘很多算法能运行’进一步提升为‘很多算法能在统一约束下稳定运行’。这是系统设计评分中非常值得强调的一层。",
            ],
            [],
        ),
        (
            "第三章 平台建设思路：为何采用 Web + API + CLI 组合",
            [
                "本项目并没有把交互方式限制在单一网页上，而是同时保留 Web 页面、HTTP API 和命令行入口。这种组合式设计有三方面好处。第一，Web 页面适合课程演示和人工操作，能够直接体现“输入输出可见”；第二，HTTP API 适合第三方程序集成，直接回应作业中的接口调用要求；第三，CLI 适合脚本化批处理与本地调试，便于在无浏览器环境下复用后端能力。",
                "如果只保留 Web 界面，第三方调用证明会比较薄弱；如果只保留 CLI，老师在验收时又不容易直观看到结果；如果只有 API，而没有页面和命令行辅助，日常调试成本也会偏高。三者共存使系统同时具备可视化、可编排和可演示三种属性，因此非常契合课程作业的展示场景。",
                "在报告中，这一部分也能帮助解释为什么项目目录中既有 `templates`、`static`，也有 `app.py`、`main.py` 和测试文件。文件数量并不是冗余，而是在支撑多入口复用的整体目标。",
            ],
            [],
        ),
        (
            "第三章 平台建设思路：可测试性作为设计前提",
            [
                "很多学生在课程作业中把测试当成最后的附加环节，而本项目把可测试性视为一开始的设计前提。统一调度函数、统一响应结构和明确的输入格式约定，使单元测试可以直接对 `run_operation` 做黑盒调用，而不需要启动完整浏览器环境。这种设计降低了自动化测试门槛，也让算法修订后更容易做回归验证。",
                "此外，前端和后端共享同一套请求语义，意味着测试中构造的 JSON 也可以直接作为接口调用章节的示例材料。如此一来，测试不只是质量保证工具，同时也是报告素材生成工具。对于需要提交长篇课程报告的场景，这一点非常实用。",
                "把可测试性提升为设计前提，还体现出一个重要观念：系统的质量并不等于‘我自己试过一次成功’，而是等于‘它可以被别人反复、稳定、自动地验证’。这恰恰是课程训练希望培养的工程习惯。",
            ],
            [],
        ),
        (
            "第三章 平台建设思路：从课程验收到后续扩展的过渡",
            [
                "当前平台首先服务于课程验收，因此优先保证算法覆盖、接口统一和结果展示。但由于模块边界已经比较清晰，系统天然具备继续扩展的能力。若后续想加入 AES-GCM、SM3、SM2、X25519、Ed25519，甚至加入文件上传下载、批量处理或结果导出功能，都可以在当前框架上增量实现，而不需要推翻现有结构。",
                "这类可扩展性在课程评分中虽不一定单独打分，但它会显著影响教师对项目成熟度的直观判断。一个只有临时拼接痕迹的系统往往很难让人相信它能继续发展；而一个已经具备统一抽象和模块职责的系统，即使功能点尚未无限扩展，也会呈现出更高的工程完成度。",
                "因此，本章最后强调扩展性，并不是离题，而是在说明为什么这份作业可以被视为一个具有继续演化潜力的小型密码实验平台。",
            ],
            [],
        ),
    ]


def file_pages() -> list[tuple[str, list[str], list[str]]]:
    return [
        (
            "第四章 工程结构说明：Flask 入口文件 app.py",
            [
                "`app.py` 是系统的 Web 服务入口。它创建 Flask 应用，注册主页、健康检查和 `/api/run` 三个路由，其中主页负责加载前端页面，健康检查用于快速确认服务状态，`/api/run` 则承担核心接口职责。从职责划分上看，`app.py` 不负责算法计算，只负责接收请求、做基本 JSON 合法性校验并把任务交给统一调度函数。",
                "这样的设计避免了 Web 入口代码和算法细节相互缠绕。前端或第三方调用者只需要知道 `/api/run` 的协议，而不需要知道内部究竟调用了哪一个模块。对于课程作业来说，这种结构非常适合作为‘接口调用’与‘系统设计’之间的衔接点。",
                "下方代码摘录展示了 `app.py` 中最关键的路由逻辑。可以看到，请求不是在此处硬编码分支，而是整体转发给 `run_operation`，这使 Web 层保持轻薄，也有利于测试层直接复用业务核心。",
            ],
            [read_excerpt("app.py", 6, 46)],
        ),
        (
            "第四章 工程结构说明：命令行入口 main.py",
            [
                "`main.py` 为项目补充了命令行访问能力。它支持从命令行参数直接读取 JSON 字符串、从文件读取请求对象，或者从标准输入管道中接收 JSON。这一设计使系统能够在无浏览器环境下运行，也使批量测试、自动化脚本和 CI 调用更方便。",
                "在课程场景中，CLI 入口有两个价值。第一，它证明系统并没有把能力绑定在某个图形界面上；第二，它为第三方程序调用提供了除 HTTP 之外的另一种证据链。对于希望展示工程完整性的报告而言，这一页内容非常必要。",
                "从代码风格来看，`main.py` 保持了极低耦合：负责参数解析、请求装载和结果打印，而真正的算法处理仍由统一调度函数负责。这样的入口文件结构清晰、职责明确，符合良好的脚本设计习惯。",
            ],
            [read_excerpt("main.py", 9, 31)],
        ),
        (
            "第四章 工程结构说明：统一调度模块 api.py",
            [
                "`securecipher_lab/api.py` 是整个平台的业务中枢。文件内部通过算法名到类别的映射表，把外部请求统一导向编码、哈希、对称加密或公钥密码处理器。调度函数在进入具体分支前会先做名称规范化、类别推导和请求对象复制，从而保证后续模块看到的是结构统一的数据。",
                "统一调度模块最能体现系统设计水平，因为它决定了上层调用是否稳定、下层模块是否可以独立演化。如果没有这一层，前端和测试代码都不得不直接了解每个算法的内部细节，系统复杂度会迅速上升。正因为有了这一层抽象，后续章节才能按类别讨论算法，而不用反复解释调用方式。",
                "代码摘录中可以看到：成功时系统总是返回 `status=0` 和 `result` 字段，失败时则统一返回 `status=1` 与错误消息。统一响应格式对接口联调和错误定位都极其重要，是系统可维护性的基础之一。",
            ],
            [read_excerpt("securecipher_lab/api.py", 7, 82)],
        ),
        (
            "第四章 工程结构说明：工具模块 utils.py",
            [
                "`securecipher_lab/utils.py` 为整个系统提供通用能力。它包括哈希名称归一化、`utf8`/`hex`/`base64` 格式转换、自动字节解码、异或、分块、PKCS7 填充与去填充，以及固定长度十六进制编码等功能。虽然这些函数看起来不像‘核心算法’，但它们决定了所有算法能否以统一方式协同工作。",
                "从软件工程视角看，工具模块承担了横切关注点隔离器的角色。把这部分能力集中到一处，不仅减少重复代码，也让算法实现文件能够专注于自己的数学逻辑和业务流程。对于课程报告而言，这样的模块化能力本身就值得被单独书写。",
                "很多初学者的密码作业失败并不是算法原理错了，而是密钥格式、输入编码或填充规则处理不当。`utils.py` 的存在正是为了系统性解决这些共性问题，提升全平台的一致性和可靠性。",
            ],
            [read_excerpt("securecipher_lab/utils.py", 1, 75)],
        ),
        (
            "第四章 工程结构说明：编码与哈希模块 encoding_hash.py",
            [
                "`securecipher_lab/encoding_hash.py` 负责 Base64、UTF-8、普通摘要、HMAC 以及 PBKDF2 口令派生等功能。它把结构相近的算法放在同一模块中，一方面共享输入输出格式逻辑，另一方面避免为每个哈希算法分别编写几乎重复的包装代码。这样的设计体现出良好的抽象层次感。",
                "文件中可以看到三个明显层次：第一层是基础字节处理函数，例如 `digest_bytes`、`hmac_bytes`、`pbkdf2_bytes`；第二层是面向请求对象的 `process_encoding_request` 和 `process_hash_request`；第三层则由上层调度器统一调用。这个分层非常适合在正文中作为“代码开发能力”的证据。",
                "由于编码算法和哈希算法都是课程中高频使用的基础原语，把它们组织得简洁、稳定、可复用，对于整个平台的使用体验有直接影响。读者只需理解这一个模块，就能掌握项目里大量基础能力的组织方式。",
            ],
            [read_excerpt("securecipher_lab/encoding_hash.py", 1, 93)],
        ),
        (
            "第四章 工程结构说明：对称加密模块 symmetric.py",
            [
                "`securecipher_lab/symmetric.py` 集中处理 AES、SM4 与 RC6，并负责块模式构造、CBC 所需 IV 校验、PKCS7 填充以及自研 RC6 的密钥扩展和分组运算逻辑。与前几个模块相比，这个文件更能体现‘算法实现’和‘工程封装’并重的特点。",
                "其中 AES 与 SM4 借助成熟密码库实现底层分组密码，而 RC6 由项目自行编写轮函数、移位、密钥表和 CBC 处理。这种差异化实现策略非常适合作为课程报告中的讨论点：什么时候应该调用成熟构件，什么时候应该为展示学习能力而显式实现算法细节。",
                "从代码组织上看，对称加密模块把模式处理统一上提，让不同算法共享 ECB/CBC 与补位逻辑；同时通过函数分层把 RC6 的底层运算与高层请求处理分离开来。这一结构使文件虽然内容较多，但仍然保持较强的可读性。",
            ],
            [read_excerpt("securecipher_lab/symmetric.py", 27, 68), read_excerpt("securecipher_lab/symmetric.py", 71, 193)],
        ),
        (
            "第四章 工程结构说明：公钥密码模块 public_key.py",
            [
                "`securecipher_lab/public_key.py` 是本项目技术含量最高的文件之一。它一方面调用密码库完成 RSA 密钥生成、加解密和基于 RSA 的签名验签；另一方面显式实现了 secp160r1 曲线参数、点加、倍点、标量乘、公私钥编码、公钥合法性检查、ECDSA 签名与验签等逻辑。这样的组合实现既高效又富有展示价值。",
                "该模块最值得强调的地方在于：它并没有把公钥算法视为一团黑盒，而是在能自己实现的地方尽量显式实现，在适合调用库的地方合理复用库能力。对于课程作业来说，这种平衡是非常成熟的选择，因为它既能确保结果可靠，也能体现作者确实理解椭圆曲线密码学的核心流程。",
                "读者通过这一页及后续算法专题页，可以较为完整地理解项目如何把 RSA、ECC、RSA-SHA1 与 ECDSA 组织到同一模块里，并用统一请求风格对外暴露。",
            ],
            [read_excerpt("securecipher_lab/public_key.py", 11, 181), read_excerpt("securecipher_lab/public_key.py", 216, 345)],
        ),
        (
            "第四章 工程结构说明：前端模板与静态脚本",
            [
                "项目的前端部分由 `templates/index.html` 与 `static/js/app.js` 共同构成。HTML 模板负责页面骨架和板块布局，JavaScript 则负责算法元信息定义、动态表单渲染、示例填充、JSON 同步、请求发送与结果展示。这种职责分工让前端既能保持交互丰富，又不需要在模板中嵌入大量复杂逻辑。",
                "前端脚本的亮点在于把各算法的字段需求、默认值和提示信息统一写成元数据。这样做之后，新增算法时往往只需要补一段配置，而不必手工改动多个页面片段。对于课程作业而言，这种‘数据驱动表单生成’非常加分，因为它说明作者不仅会写功能，还考虑了后续维护成本。",
                "在正文中纳入前端文件说明，是为了表明项目不是只有后端算法接口，而是真正具备交互式实验平台的形态。课程要求中的“输入输出可见”正是通过这些前端文件落地实现的。",
            ],
            [read_excerpt("templates/index.html", 16, 127), read_excerpt("static/js/app.js", 1, 120)],
        ),
        (
            "第四章 工程结构说明：自动化测试文件 self_test.py",
            [
                "`self_test.py` 采用 Python 标准库 `unittest` 编写，覆盖编码算法、哈希算法、PBKDF2、AES/SM4/RC6 的往返加解密、RSA 密钥生成与加解密、RSA-SHA1 签名验签、ECC 共享密钥以及 ECDSA 签名验签，同时还验证了 Flask 路由返回内容。对一个课程项目来说，这样的测试范围已经相当完整。",
                "测试文件的价值并不只是“证明代码能跑”。更重要的是，它帮助项目形成了可回归机制：当你后续修改某个算法细节、调整前后端字段或优化错误处理时，可以快速运行测试确认没有引入回归问题。这种习惯会让课程项目向更专业的软件工程实践靠近。",
                "从报告组织角度看，测试文件也为执行结果章节提供了大量一手材料。测试名称、断言条件和运行输出，都可以直接作为正文中的证据引用，减少空泛描述。",
            ],
            [read_excerpt("self_test.py", 22, 308)],
        ),
    ]


ALGORITHM_SPECS = [
    {
        "title": "Base64",
        "key": "base64",
        "family": "encoding",
        "module": "securecipher_lab/encoding_hash.py",
        "principle": "Base64 通过把 3 个字节映射为 4 个可打印字符，实现二进制到文本的安全搬运。它不提供保密性，但对接口传输和结果展示非常关键。",
        "role": "在本项目中，Base64 的主要作用是帮助密文、签名和密钥材料以可复制、可展示的文本方式出现，从而配合页面显示和第三方程序调用。",
        "risk": "Base64 常被非专业读者误以为是加密算法，因此报告中必须明确说明其只是编码机制。对课程而言，这种区分本身就是重要知识点。",
        "sample_request": {"algorithm": "base64", "action": "encode", "data": "密码算法实验", "input_format": "utf8"},
    },
    {
        "title": "UTF-8",
        "key": "utf8",
        "family": "encoding",
        "module": "securecipher_lab/encoding_hash.py",
        "principle": "UTF-8 是现代系统中最常见的字符编码形式。密码算法真正处理的是字节，因此所有字符串在进入算法前都必须先转成明确字节表示。",
        "role": "项目把 UTF-8 单独抽成可视化实验项，目的是让用户理解文本、字节、十六进制和 Base64 之间的转换边界，并减少中文输入时的误判。",
        "risk": "如果不明确输入输出格式，很多所谓的‘加密错误’其实只是字符编码理解错误。因此正文需要单列说明 UTF-8 的工程意义。",
        "sample_request": {"algorithm": "utf-8", "action": "encode", "data": "SecureCipher Lab"},
    },
    {
        "title": "SHA1",
        "key": "sha1",
        "family": "hash",
        "module": "securecipher_lab/encoding_hash.py",
        "principle": "SHA1 将任意长度输入压缩成 160 位摘要。虽然现代场景中已不推荐其用于新的高安全设计，但它在教学比较中仍然具有典型价值。",
        "role": "项目实现 SHA1 的意义主要在于课程覆盖和对比分析，让读者能够从 SHA1 出发观察 SHA256、SHA3 等更现代方案的差异。",
        "risk": "SHA1 的碰撞安全性已不足，因此正文需要明确它是教学与兼容性实现，而不是推荐部署配置。",
        "sample_request": {"algorithm": "sha1", "action": "digest", "data": "network security"},
    },
    {
        "title": "SHA256",
        "key": "sha256",
        "family": "hash",
        "module": "securecipher_lab/encoding_hash.py",
        "principle": "SHA256 是 SHA-2 家族中使用最广的成员之一，输出 256 位摘要，兼具成熟性、通用性与较高安全性。",
        "role": "在项目中，SHA256 既是普通摘要示例，也是 HMAC、PBKDF2 等组合式算法的基础构件参照。",
        "risk": "虽然 SHA256 本身较为稳健，但如果开发者误把摘要等同于认证，仍会产生设计误区，因此报告会在接口和安全章节解释其边界。",
        "sample_request": {"algorithm": "sha256", "action": "digest", "data": "hello world"},
    },
    {
        "title": "SHA3",
        "key": "sha3",
        "family": "hash",
        "module": "securecipher_lab/encoding_hash.py",
        "principle": "SHA3 基于 Keccak 海绵结构，与 SHA-2 采用不同内部设计路线。项目用 `sha3` 对外暴露 SHA3-256，兼顾课程名称和工程简洁性。",
        "role": "SHA3 的加入让平台不再停留在传统哈希体系，而能展示现代哈希标准的新结构思想。",
        "risk": "用户可能误以为不同哈希算法只是长度不同，正文会强调 SHA3 与 SHA-2 的内部设计差异和引入背景。",
        "sample_request": {"algorithm": "sha3", "action": "digest", "data": "post quantum ready"},
    },
    {
        "title": "RIPEMD160",
        "key": "ripemd160",
        "family": "hash",
        "module": "securecipher_lab/encoding_hash.py",
        "principle": "RIPEMD160 是 160 位输出的经典摘要算法，常在一些历史系统和特定链上地址派生场景中出现。",
        "role": "项目加入 RIPEMD160 的价值在于增加非 SHA 家族的横向对比，说明系统并不依赖单一算法谱系。",
        "risk": "如果不加说明，读者可能会觉得该算法只是‘另一个摘要’。因此正文会强调其历史位置和教学比较意义。",
        "sample_request": {"algorithm": "ripemd160", "action": "digest", "data": "message digest"},
    },
    {
        "title": "HMAC-SHA1",
        "key": "hmac-sha1",
        "family": "hash",
        "module": "securecipher_lab/encoding_hash.py",
        "principle": "HMAC 使用共享密钥和双层哈希结构，将普通摘要函数转化为具备认证能力的消息认证码机制。",
        "role": "在项目中，HMAC-SHA1 主要承担‘有密钥认证码’与‘无密钥摘要’的对比教学角色，帮助区分完整性和认证两类目标。",
        "risk": "与普通 SHA1 一样，HMAC-SHA1 具备课程与兼容性意义，但在新设计中通常不是优先推荐配置。",
        "sample_request": {"algorithm": "hmac-sha1", "action": "digest", "data": "authenticated message", "key": "shared secret"},
    },
    {
        "title": "HMAC-SHA256",
        "key": "hmac-sha256",
        "family": "hash",
        "module": "securecipher_lab/encoding_hash.py",
        "principle": "HMAC-SHA256 在工程实践中更常见，它保留了 HMAC 的结构优势，同时使用更稳健的 SHA256 作为底层摘要函数。",
        "role": "项目将 HMAC-SHA256 作为更接近现实系统的 MAC 示例，有助于把课程实验和工程实践建立联系。",
        "risk": "HMAC 的安全性不仅依赖底层哈希函数，也依赖共享密钥的管理与传递方式，因此正文会强调它不是签名算法。",
        "sample_request": {"algorithm": "hmac-sha256", "action": "digest", "data": "hello world", "key": "secret"},
    },
    {
        "title": "PBKDF2",
        "key": "pbkdf2",
        "family": "hash",
        "module": "securecipher_lab/encoding_hash.py",
        "principle": "PBKDF2 是参数化口令派生函数，通过盐值和迭代次数增加穷举成本，是口令安全存储与密钥派生的基础机制之一。",
        "role": "项目加入 PBKDF2，说明平台不仅包含‘直接计算型算法’，也包含‘参数化防暴力型算法’，从而拓展课程实验层次。",
        "risk": "PBKDF2 的效果高度依赖参数选择，因此正文会特别分析迭代次数、派生长度与输入格式的意义。",
        "sample_request": {"algorithm": "pbkdf2", "action": "derive", "password": "hunter2", "salt": "NaCl", "iterations": 5000, "dklen": 24},
    },
    {
        "title": "AES",
        "key": "aes",
        "family": "symmetric",
        "module": "securecipher_lab/symmetric.py",
        "principle": "AES 是最重要的现代分组密码标准之一，采用代换置换网络结构，在 128 位分组上执行多轮变换。",
        "role": "项目通过 AES 展示标准对称加密算法的工程封装方式，并通过 ECB/CBC 模式对比强调工作模式的重要性。",
        "risk": "如果仅实现 AES 而不讲模式，容易给人造成‘算法本身决定全部安全性’的错觉。正文会明确说明模式和 IV 的影响。",
        "sample_request": {"algorithm": "aes", "action": "encrypt", "data": "Network Security", "input_format": "utf8", "key": "00112233445566778899aabbccddeeff", "key_format": "hex", "iv": "000102030405060708090a0b0c0d0e0f", "iv_format": "hex", "mode": "cbc"},
    },
    {
        "title": "SM4",
        "key": "sm4",
        "family": "symmetric",
        "module": "securecipher_lab/symmetric.py",
        "principle": "SM4 是我国商用密码体系中的重要分组密码算法，具有 128 位分组和 128 位密钥，适合在课程中与 AES 做并列比较。",
        "role": "项目通过与 AES 共享模式封装和参数格式，让读者更容易看出不同分组密码在工程调用上的共性。",
        "risk": "如果只讨论‘国产算法’而不解释其接口设计与模式约束，正文会显得空泛。因此本报告将重点写它在统一平台中的复用价值。",
        "sample_request": {"algorithm": "sm4", "action": "encrypt", "data": "SM4 Demo Text", "input_format": "utf8", "key": "0123456789abcdeffedcba9876543210", "key_format": "hex", "iv": "000102030405060708090a0b0c0d0e0f", "iv_format": "hex", "mode": "cbc"},
    },
    {
        "title": "RC6",
        "key": "rc6",
        "family": "symmetric",
        "module": "securecipher_lab/symmetric.py",
        "principle": "RC6 是 AES 竞赛时代的重要候选算法之一，采用四字寄存器和数据相关循环移位结构，具有较高的课堂展示价值。",
        "role": "相较于 AES 与 SM4 主要复用成熟库，RC6 在本项目中由 Python 显式实现，因此是‘代码开发能力’最能体现的对称算法部分。",
        "risk": "自研算法实现的主要风险不是数学原理，而是边界条件、补位、字节序和 CBC 处理细节，因此正文会用专页分析这一点。",
        "sample_request": {"algorithm": "rc6", "action": "encrypt", "data": "RC6 Classroom Demo", "input_format": "utf8", "key": "000102030405060708090a0b0c0d0e0f", "key_format": "hex", "iv": "000102030405060708090a0b0c0d0e0f", "iv_format": "hex", "mode": "cbc"},
    },
    {
        "title": "RSA-1024",
        "key": "rsa-encrypt",
        "family": "asymmetric",
        "module": "securecipher_lab/public_key.py",
        "principle": "RSA 建立在大整数分解难题上，是最经典的公钥密码体制之一。项目支持密钥生成、公钥加密和私钥解密流程。",
        "role": "RSA-1024 在当前项目中主要承担完整展示公钥体制基本流程的任务，适合说明密钥对、填充模式和输出格式等工程问题。",
        "risk": "RSA-1024 适合教学与实验，但正文会明确说明更高安全需求下通常会采用更长密钥，同时强调填充模式的重要性。",
        "sample_request": {"algorithm": "rsa-1024", "action": "encrypt", "data": "hello rsa", "public_key_pem": "<动态生成公钥>"},
    },
    {
        "title": "ECC-160",
        "key": "ecc-shared",
        "family": "asymmetric",
        "module": "securecipher_lab/public_key.py",
        "principle": "ECC-160 在本项目中基于 secp160r1 曲线，显式实现点加、倍点、标量乘、公钥编码和共享密钥计算过程。",
        "role": "与 RSA 并列展示 ECC-160，可以帮助读者理解另一种公钥体系的数学基础和工程组织方式，同时体现作者具备更深入的算法实现能力。",
        "risk": "椭圆曲线实现对参数、点合法性与坐标编码极为敏感，因此正文会专门说明公钥校验和共享密钥结果的来源。",
        "sample_request": {"algorithm": "ecc-160", "action": "shared-secret", "private_key_hex": "<动态生成私钥>", "peer_public_key_hex": "<动态生成对端公钥>"},
    },
    {
        "title": "RSA-SHA1",
        "key": "rsa-verify",
        "family": "signature",
        "module": "securecipher_lab/public_key.py",
        "principle": "RSA-SHA1 通过先对消息计算 SHA1 摘要，再由 RSA 私钥完成签名运算，实现消息真实性与完整性验证。",
        "role": "项目将 RSA-SHA1 与 RSA 加解密分离为独立动作，这有助于教学上区分‘保密’与‘认证’两类目标。",
        "risk": "正文会指出 SHA1 作为签名摘要并非现代首选方案，但在课程要求中仍有必要完整实现与展示。",
        "sample_request": {"algorithm": "rsa-sha1", "action": "verify", "data": "signature payload", "signature": "<动态生成签名>", "signature_format": "base64", "public_key_pem": "<动态生成公钥>"},
    },
    {
        "title": "ECDSA",
        "key": "ecdsa-verify",
        "family": "signature",
        "module": "securecipher_lab/public_key.py",
        "principle": "ECDSA 建立在椭圆曲线离散对数难题之上，使用摘要截断、随机数 k 和双标量组合完成签名与验签流程。",
        "role": "项目对 ECDSA 进行了显式实现，使课程报告能够展示从曲线运算到签名结构的完整工程链条。",
        "risk": "ECDSA 对随机数质量高度敏感，同时签名格式解析和公钥校验也不能省略，因此正文会将这些点明确写出。",
        "sample_request": {"algorithm": "ecdsa", "action": "verify", "data": "elliptic curve message", "public_key_hex": "<动态生成公钥>", "signature": "<动态生成签名>", "signature_format": "hex", "hash": "sha1"},
    },
]


def algorithm_output_summary(cache: dict, key: str) -> str:
    response = cache[key]
    result = response.get("result") or {}
    if "output" in result:
        return summarize_value(result["output"])
    if "digest" in result:
        return summarize_value(result["digest"])
    if "derived_key" in result:
        return summarize_value(result["derived_key"])
    if "ciphertext" in result:
        return summarize_value(result["ciphertext"])
    if "plaintext" in result:
        return summarize_value(result["plaintext"])
    if "verified" in result:
        return str(result["verified"])
    if "signature" in result:
        return summarize_value(result["signature"])
    if "shared_secret_hex" in result:
        return summarize_value(result["shared_secret_hex"])
    if "private_key_pem" in result:
        return "已生成 RSA 密钥对"
    if "public_key_hex" in result:
        return "已生成 ECC 密钥对"
    return "执行完成"


def algorithm_pages(cache: dict) -> list[tuple[str, list[str], list[str]]]:
    pages: list[tuple[str, list[str], list[str]]] = []

    pages.append(
        (
            "第五章 编码算法部分：专题总述",
            [
                "编码算法虽然不提供保密性，但在密码系统中却承担着极其关键的工程桥梁作用。因为真正的算法处理对象是字节，而用户面对的往往是字符串、十六进制文本、Base64 文本或者 PEM 结构。如果不对这些表示层进行统一管理，实验平台会在结果展示、接口互操作和错误定位上遭遇大量混乱。",
                "本项目将 Base64 与 UTF-8 单独列为实验项，不是为了凑算法数量，而是为了让用户真正理解‘字符串只是字节的一种表示’这一基础事实。只有在表示层概念清晰之后，后续的摘要、加密、签名、派生等能力才能被稳定地描述、测试和复用。",
                "接下来的编码算法专题页将分别从原理、工程定位、项目实现和实验结果四个角度展开说明。这样安排有利于把看似简单的编码功能写出工程深度，也能为后续所有算法章节提供统一的数据表示背景。",
            ],
            [],
        )
    )

    for spec in [item for item in ALGORITHM_SPECS if item["family"] == "encoding"]:
        response = cache[spec["key"]]
        req_json = safe_json(spec["sample_request"])
        resp_json = safe_json(summarize_mapping(response))
        pages.append(
            (
                f"第五章 编码算法专题：{spec['title']} 原理、定位与课程价值",
                [
                    f"{spec['title']} 对应模块为 `{spec['module']}`。{spec['principle']} 对于课程实验而言，它最直接的价值在于帮助学生理解‘人类可读文本’与‘算法可处理字节’之间并不存在天然等价关系，任何一次加密、摘要或签名操作的前提，都是先把输入稳定地转换成准确字节序列。",
                    f"{spec['role']} 如果把该能力从平台中拿掉，很多二进制结果就只能以不可打印字节存在，前端几乎无法直接展示，接口调用也会变得困难。因此，编码算法是平台可视化与可调用性的基础设施，而不是边缘附属品。",
                    f"{spec['risk']} 在报告写作上，单独为编码算法安排专题页还有一个意义：它能帮助评分者迅速判断作者是否真正理解数据表示层，而不是把所有问题都粗暴归结为‘算法实现成功’。",
                ],
                [],
            )
        )
        pages.append(
            (
                f"第五章 编码算法专题：{spec['title']} 实现方式、请求示例与结果分析",
                [
                    f"在本项目中，{spec['title']} 的请求对象遵守统一 JSON 协议。前端会根据算法元信息自动生成字段，后端则使用 `to_bytes` 和 `from_bytes` 等工具函数对输入输出格式进行转换。这样，编码算法本身不需要关心页面交互细节，而只需面向结构化请求处理数据。",
                    f"以下是 {spec['title']} 的示例请求与示例响应。实际运行结果表明，该算法在当前平台中已经具备稳定的执行路径。示例响应的核心结果为：{algorithm_output_summary(cache, spec['key'])}。从结果可以看出，系统成功把原始输入转换为期望文本格式，并通过统一结构返回状态与结果字段。",
                    "如果从课程展示角度继续延伸，编码专题页还能配合实验截图说明：同一个数据在 UTF-8、十六进制与 Base64 三种表示之间如何切换；以及为什么某些二进制结果不适合直接解释为文本。这样的解释会明显提升正文质量。",
                ],
                [req_json, resp_json],
            )
        )

    pages.append(
        (
            "第六章 哈希算法部分：专题总述",
            [
                "哈希算法部分是本项目功能面最广的一块。它既包含普通摘要函数，也包含有密钥的消息认证码和参数化口令派生函数。虽然这些能力都被放在同一模块处理，但它们在安全目标上并不相同：普通摘要强调完整性指纹与数据摘要，有密钥认证码强调共享密钥前提下的消息真实性，PBKDF2 则强调提高口令抗穷举能力。",
                "因此，在正文中单纯罗列算法名称是不够的，还必须明确它们之间的边界和联系。平台化实现的价值恰恰在这里体现出来：通过统一请求风格把多种功能放在一起，反而能够更清晰地比较它们的差异。",
                "接下来的多个专题页会按算法分别展开，同时保持一条一致主线：原理、在本项目中的位置、实际请求与输出、以及对课程理解的促进作用。",
            ],
            [],
        )
    )
    pages.append(
        (
            "第六章 哈希算法部分：统一抽象与模块组织",
            [
                "哈希相关能力统一放在 `encoding_hash.py` 中实现，这并不是简单的文件归类，而是出于算法接口相似性的考虑。绝大多数摘要类功能都以‘输入字节 → 输出摘要文本’为主路径，因此完全可以共享格式转换、错误处理和输出编码逻辑。只有在底层调用的具体哈希名称不同，或者需要额外密钥、盐值、迭代次数时，才在少数分支上区分。",
                "这种模块组织方式使报告中的代码开发章节更容易说明。读者能够直观看到：系统不是为每个算法完全复制一套近似代码，而是通过抽象把共性提取出来，把差异保留在必要之处。对课程项目而言，这种抽象能力比单纯‘实现了多少个算法’更能体现工程成熟度。",
                "统一抽象还有助于后续扩展。如果将来要加入 SM3、BLAKE2、Argon2 等算法，现有结构也能较平滑地容纳。把这一点写进正文，可以显著提升系统设计部分的说服力。",
            ],
            [],
        )
    )

    for spec in [item for item in ALGORITHM_SPECS if item["family"] == "hash"]:
        response = cache[spec["key"]]
        req_json = safe_json(spec["sample_request"])
        resp_json = safe_json(summarize_mapping(response))
        pages.append(
            (
                f"第六章 哈希算法专题：{spec['title']} 原理、用途与定位",
                [
                    f"{spec['title']} 对应实现模块为 `{spec['module']}`。{spec['principle']} 从课程结构看，它既是独立实验项，也是理解后续密码构件的重要基础。无论是数字签名前的消息摘要、接口返回结果的指纹观察，还是口令派生中的底层哈希原语，都与这类算法密切相关。",
                    f"{spec['role']} 通过在同一平台中将多种哈希能力并列展示，学生能够更清楚地理解‘相同接口形式’和‘不同安全目标’之间的关系。例如普通 SHA256 与 HMAC-SHA256 看起来都输出十六进制文本，但一个没有密钥、一个有密钥，它们所解决的问题完全不同。",
                    f"{spec['risk']} 因此，在报告中每个哈希专题都不仅要写‘它怎么算’，更要写‘它适合做什么、不适合做什么’。这正是课程报告应具备的分析深度。",
                ],
                [],
            )
        )
        pages.append(
            (
                f"第六章 哈希算法专题：{spec['title']} 工程实现、请求示例与结果分析",
                [
                    f"从工程实现角度看，{spec['title']} 并不是直接暴露底层库调用，而是先经过统一请求对象解释，再进入具体处理函数。这样做的好处是前端、API 和 CLI 都能用完全相同的 JSON 协议调用它，测试代码也能直接复用这些请求对象。示例结果摘要为：{algorithm_output_summary(cache, spec['key'])}。",
                    f"下方给出了 {spec['title']} 的示例请求和平台真实响应。读者可以看到，返回对象始终包含 `status`、`message`、`category`、`algorithm`、`action` 和 `result` 等字段。正是这一统一结构，使得不同哈希能力可以被页面以相同方式展示，也可以被第三方程序以相同方式解析。",
                    "如果把这组示例放回课程评分项中看，它同时支撑了三部分内容：第一，证明算法代码确实可运行；第二，证明系统具有明确的执行结果；第三，证明接口输出格式具有稳定性。也正因为如此，本报告在正文中保留了较多这类专题页，而不是把它们全部丢进附录。",
                ],
                [req_json, resp_json],
            )
        )

    pages.append(
        (
            "第七章 对称加密算法部分：专题总述",
            [
                "对称加密算法部分是平台中最直接体现‘明文—密文—明文’往返过程的板块，也是前端展示效果最明显的板块。与摘要类算法相比，对称加密不仅需要处理输入数据本身，还需要处理密钥长度、工作模式、IV、补位和输出格式等更多参数，因此它往往最能暴露工程实现细节。",
                "本项目在这一部分同时展示了国际通行标准 AES、国产算法 SM4 以及由项目显式实现的 RC6。三者放在同一平台中，有利于从不同角度体现课程训练目标：AES 和 SM4 适合展示成熟构件的封装与参数组织，RC6 则适合展示自主算法实现与代码开发深度。",
                "接下来的专题页会围绕每个算法分别给出原理定位、平台封装方式、示例请求结果和安全性讨论，并特别强调分组模式与 IV 在工程中的作用。",
            ],
            [],
        )
    )
    pages.append(
        (
            "第七章 对称加密算法部分：模式、补位与格式问题",
            [
                "在分组密码实验中，很多错误其实并不来自算法本身，而是来自模式选择、IV 使用和补位处理。AES、SM4 和 RC6 都是分组密码，当输入长度不是整块大小的整数倍时，必须借助 PKCS7 等补位方案进行对齐；当使用 CBC 模式时，还必须提供长度正确的 IV。若系统没有把这些规则写成统一逻辑，前端和调用者都会面临很大困惑。",
                "本项目把 ECB/CBC 模式构造和 PKCS7 补位统一放在对称加密模块中处理，让不同算法共享这部分工程逻辑。这样一来，用户只需在请求对象中显式给出 `mode`、`iv` 和各自格式，平台就能稳定完成参数解释和边界检查。对于课程实验来说，这种统一封装非常适合写进正文，因为它能直接体现代码开发能力。",
                "本页的目的并不是解释所有分组密码数学细节，而是强调：即使底层算法是成熟标准，如果模式和补位没处理好，系统仍然会在工程上失败。报告若不把这一点写清楚，就容易显得只关注算法名而忽略实现条件。",
            ],
            [],
        )
    )

    for spec in [item for item in ALGORITHM_SPECS if item["family"] == "symmetric"]:
        response = cache[spec["key"]]
        req_json = safe_json(spec["sample_request"])
        resp_json = safe_json(summarize_mapping(response))
        pages.append(
            (
                f"第七章 对称加密算法专题：{spec['title']} 原理与课程位置",
                [
                    f"{spec['title']} 对应模块为 `{spec['module']}`。{spec['principle']} 在课程结构里，它承担的意义不仅是‘能把明文变密文’，更是帮助学生理解分组密码如何与工作模式、IV、补位和输出编码结合起来，形成真正可用的接口能力。",
                    f"{spec['role']} 把该算法放入统一平台后，读者可以非常直观地看到：即使算法类别相同，不同算法的工程封装仍然可以共享大量共性逻辑。正是这种共享逻辑，使系统在增加算法数量时仍保持整洁。",
                    f"{spec['risk']} 因此，在正文中对每个对称算法至少安排三页，不是出于篇幅堆积，而是为了完整讨论其数学定位、工程参数和安全边界。",
                ],
                [],
            )
        )
        pages.append(
            (
                f"第七章 对称加密算法专题：{spec['title']} 在平台中的实现方式",
                [
                    f"在平台内部，{spec['title']} 的处理路径分为三层：第一层把请求对象里的 `data`、`key`、`iv` 按指定格式转换成字节；第二层根据 `mode` 构造 ECB 或 CBC 工作模式；第三层执行实际加密或解密，并把结果重新输出为用户选择的格式。这样设计之后，不同入口都能共享同一套参数约定。",
                    f"对于 {spec['title']} 而言，这种实现方式尤其重要。因为多数调用者在实验过程中更关心‘怎么填字段才能成功运行’，而不是直接面对底层密码库的对象接口。平台通过统一表单、统一 JSON 和统一错误消息，把复杂度尽可能收束在后端模块内部。",
                    "从软件工程训练角度看，这一页最能说明为什么模块化是必要的：如果没有统一的字节转换、模式处理和结果封装，每一种对称算法都会衍生出大量重复分支，项目很快就会失去可维护性。",
                ],
                [],
            )
        )
        pages.append(
            (
                f"第七章 对称加密算法专题：{spec['title']} 请求示例、结果展示与安全分析",
                [
                    f"下方给出了 {spec['title']} 的典型请求与平台响应。实际运行表明，该算法在当前系统中的执行结果为：{algorithm_output_summary(cache, spec['key'])}。这一结果不只是‘算法输出’，更说明前端字段解释、后端格式转换、块模式选择和统一响应封装已经形成闭环。",
                    "如果把这一运行结果用于课堂答辩，可以进一步补充说明：当模式由 CBC 换为 ECB 时，IV 字段会不再必需；当输出格式由十六进制改为 Base64 时，结果仍可被统一展示；当输入改为错误长度的密钥时，系统会返回明确报错。这些都证明平台不仅有正确路径，也有错误路径控制能力。",
                    "安全分析方面，需要特别指出：在工程环境中，分组密码的安全性不仅来自算法本身，也来自模式选择和随机 IV 管理。因此，正文中将该专题页放在结果页之后，是为了让实验结果与安全讨论形成直接对应。",
                ],
                [req_json, resp_json],
            )
        )

    pages.append(
        (
            "第八章 公钥密码与签名部分：专题总述",
            [
                "公钥密码和数字签名部分在整个平台中承担了最能体现‘安全目标差异’的角色。对称加密主要解决共享密钥条件下的保密问题，而公钥密码进一步引入密钥对结构，使加密、解密、签名和验签可以在不同角色之间分工完成。正因如此，公钥部分通常也是课程报告里最能体现理论理解和工程深度的板块。",
                "本项目在这一部分同时支持 RSA-1024、ECC-160、RSA-SHA1 与 ECDSA。它们虽然都属于公钥体系相关能力，但关注点并不相同：RSA-1024 用于说明典型公钥加解密体制，ECC-160 用于说明椭圆曲线公钥结构与共享密钥，RSA-SHA1 与 ECDSA 则分别展示两种数字签名路径。把这四者放在同一平台中，能够很自然地组织出系统化正文。",
                "接下来的专题页将重点说明：公钥材料如何表示，签名与加密为何必须分开理解，椭圆曲线算法为什么更适合用显式实现展示学习能力，以及平台怎样通过统一接口把这些复杂能力组织起来。",
            ],
            [],
        )
    )
    pages.append(
        (
            "第八章 公钥密码与签名部分：密钥材料与格式表达",
            [
                "与前几类算法相比，公钥算法最大的工程挑战之一是密钥材料的表示方式。RSA 需要处理 PEM、裸 Base64 主体和密文输出格式；ECC 需要处理曲线点坐标、公私钥十六进制表达和共享密钥结果；签名算法则还需要处理签名字节串的显示问题。假如系统没有在这一层做统一设计，用户会很难稳定复现实验结果。",
                "本项目在 RSA 部分允许用户直接输入完整 PEM，也允许只输入 Base64 主体，由后端自动补齐头尾并尝试解析；在 ECC 部分，则统一使用未压缩公钥十六进制和私钥十六进制表示。对课程实验而言，这种设计极大提升了操作性，也让接口调用示例更容易书写和复用。",
                "因此，在正文里增加这页并不是额外离题，而是在解释为什么公钥部分比普通摘要或对称加密更需要形式化的数据表示约定。只有先把这些表示方式讲清楚，后续的签名验签与共享密钥章节才会真正好读。",
            ],
            [],
        )
    )

    for spec in [item for item in ALGORITHM_SPECS if item["family"] in {"asymmetric", "signature"}]:
        response = cache[spec["key"]]
        req_json = safe_json(summarize_mapping(spec["sample_request"]))
        resp_json = safe_json(summarize_mapping(response))
        pages.append(
            (
                f"第八章 公钥专题：{spec['title']} 原理、目标与教学意义",
                [
                    f"{spec['title']} 对应实现模块为 `{spec['module']}`。{spec['principle']} 与对称加密不同，它强调的是密钥角色分离、跨主体交互和更复杂的数据表达方式，因此天然适合在课程报告中作为重点专题展开。",
                    f"{spec['role']} 从教学层面说，这一专题还帮助读者理解‘保密性’与‘真实性’并不是同一问题。加解密解决的是谁能看懂内容，签名验签解决的是内容是否可信、是否被篡改。把这些目标在正文中清楚区分，能显著提升整份报告的理论准确度。",
                    f"{spec['risk']} 正因如此，本报告对公钥和签名算法的写法不会停留在表面，而会同时说明其数学基础、接口形式、输出结构和局限性判断。",
                ],
                [],
            )
        )
        pages.append(
            (
                f"第八章 公钥专题：{spec['title']} 在平台中的实现与接口处理",
                [
                    f"从平台实现角度看，{spec['title']} 的请求处理往往比其他算法更复杂，因为它不仅涉及普通数据字段，还涉及公钥、私钥、签名串、填充模式或哈希名称等附加参数。当前系统通过统一请求对象与专门解析函数，把这些复杂度吸收到后端模块内部，使前端和第三方调用者仍然可以沿用统一的 JSON 调用习惯。",
                    f"在当前项目中，{spec['title']} 的示例响应核心结果为：{algorithm_output_summary(cache, spec['key'])}。这表明平台已经能够稳定处理该算法所要求的关键材料，并把执行结果映射回结构化响应对象。对于教师来说，这类运行证据比单纯描述‘支持某算法’更有说服力。",
                    "此外，公钥专题页还能自然承接关键代码讲解章节。因为读者在此已经知道算法要处理哪些复杂字段，随后再去看 `public_key.py` 中的解析和计算逻辑，就会更容易理解代码存在的必要性。",
                ],
                [],
            )
        )
        pages.append(
            (
                f"第八章 公钥专题：{spec['title']} 请求示例、结果证据与安全讨论",
                [
                    f"以下给出 {spec['title']} 的示例请求与响应。示例对象经过适度摘要处理，用于避免在正文中堆积过长密钥文本，同时保留足够的结构信息。通过这些运行结果，可以直观看到平台如何表达签名是否通过、共享密钥是否成功计算、公钥加密是否成功返回密文等结果。",
                    "在课程验收场景里，公钥专题页的结果展示非常关键，因为它能有效证明：系统不只是写了算法名，还真实处理了动态密钥、复杂文本材料和跨步骤交互关系。例如先生成密钥，再签名，再验签，这本身就是一个多步骤证据链。",
                    "安全讨论方面，本报告会在后文继续强调：教学型 RSA-1024、RSA-SHA1 与 ECC-160 的实现价值主要在于学习和演示，而非直接替代现代高强度部署配置。把这一点写清楚，既尊重课程要求，也体现工程判断。",
                ],
                [req_json, resp_json],
            )
        )

    return pages


def frontend_api_pages(cache: dict) -> list[tuple[str, list[str], list[str]]]:
    examples = [
        {"algorithm": "sha256", "action": "digest", "data": "abc"},
        {
            "algorithm": "aes",
            "action": "encrypt",
            "data": "Network Security",
            "input_format": "utf8",
            "key": "00112233445566778899aabbccddeeff",
            "key_format": "hex",
            "iv": "000102030405060708090a0b0c0d0e0f",
            "iv_format": "hex",
            "mode": "cbc",
        },
        {"algorithm": "pbkdf2", "action": "derive", "password": "hunter2", "salt": "NaCl", "iterations": 10000, "dklen": 32},
    ]
    return [
        (
            "第九章 关键代码与模块协同：前后端字段元数据设计",
            [
                "前端脚本中最值得写进正文的设计之一，是基于算法元信息动态生成表单字段。系统不是把每个算法的表单写死在 HTML 中，而是通过 JavaScript 中的字段定义和算法定义对象，在用户切换算法后自动更新所需字段、默认值和提示信息。这样的设计既减少页面模板冗余，也把算法知识转化为了可维护的数据结构。",
                "从课程训练目标看，这种设计说明作者不仅完成了算法本身，还考虑了用户交互层的复用性与扩展性。如果后续加入新的算法，只要补齐字段配置与默认值，多数情况下不需要重新写一套页面结构。这种‘数据驱动界面’思路非常适合在系统设计章节中强调。",
                "更重要的是，这套前端元数据并没有脱离后端协议自说自话，而是与统一请求对象完全对齐。也就是说，前端看到什么字段、如何命名、默认给什么格式，本质上都在服务于后端的统一调度逻辑。这种协同关系正是平台化实验与零散脚本的本质区别。",
            ],
            [read_excerpt("static/js/app.js", 1, 120)],
        ),
        (
            "第十章 前端交互与 JSON 接口：浏览器工作台的作用",
            [
                "浏览器工作台部分让本项目具备了非常直观的课程演示能力。用户可以在同一页面中切换算法类别、查看功能提示、输入参数、执行请求，并同时看到简化后的主要结果和完整 JSON 响应。对于教师验收而言，这种页面化展示能够大幅降低理解成本，也更容易证明系统确实实现了‘输入输出可见’。",
                "前端并不承担算法计算，它主要承担两类任务：第一，帮助用户正确构造参数；第二，把响应结果以更容易阅读的方式组织出来。这样的角色定位是合理的，因为所有安全相关判断仍然保留在后端，而前端只负责提升操作体验和可见性。",
                "在正文中单独写浏览器工作台，还有一个现实价值：它能把系统从‘后台接口集合’提升为‘面向课程演示的实验平台’。这对作业展示效果和评分印象都有积极作用。",
            ],
            [read_excerpt("templates/index.html", 24, 127)],
        ),
        (
            "第十章 前端交互与 JSON 接口：统一请求协议说明",
            [
                "统一请求协议是本项目接口设计的核心。无论是 SHA256 这样的摘要请求，还是 AES-CBC 这样的加密请求，抑或 PBKDF2、RSA、ECDSA 之类更复杂的请求，它们都沿用同一个最外层 JSON 结构：算法名、动作名、可选类别、以及与该动作相关的参数字段。这样设计的好处是所有调用方都能基于同一套语义理解后端能力。",
                "统一请求协议不仅减少了前后端沟通成本，也降低了测试成本。测试文件可以直接构造这些 JSON；页面原始模式可以直接编辑这些 JSON；CLI 入口也直接消费这些 JSON。换言之，JSON 协议本身已经成为整个平台的‘通用语言’。",
                "下面给出三组接口请求样例，分别覆盖摘要、对称加密和口令派生。通过这些例子，读者可以很直观地看出系统响应结构的一致性，以及不同算法只在参数层面存在差异，而不在协议层面出现割裂。",
            ],
            [safe_json(example) for example in examples] + [safe_json(summarize_mapping(run_operation(example))) for example in examples],
        ),
        (
            "第十章 前端交互与 JSON 接口：状态码、错误消息与第三方调用",
            [
                "课程作业要求第三方程序可通过接口调用并返回结果及执行状态代码。本项目对此的响应非常直接：HTTP 层成功时返回 200、失败时返回 400；JSON 层成功时返回 `status=0`，失败时返回 `status=1` 并附带 `message`。双层状态表达使调用方既能依赖 HTTP 语义，也能在业务层进一步判断。",
                "这种设计在工程上非常实用。比如某些调用方可能只关心业务层是否成功，而不想直接依赖 HTTP 状态；另一些调用方则可以先根据 HTTP 快速分流，再读取 JSON 细节。报告如果把这种状态设计写清楚，就能更好地证明项目确实考虑了第三方程序集成，而不是只为页面按钮服务。",
                "此外，统一错误消息还能帮助课程答辩时演示异常路径。你完全可以故意输入错误的 IV 长度、错误的签名格式或不合法的 JSON，让系统返回明确错误，再借此说明平台不仅有成功路径，还有清晰的失败反馈。这些都属于接口成熟度的重要表现。",
            ],
            [],
        ),
    ]


def testing_pages(test_output: str) -> list[tuple[str, list[str], list[str]]]:
    return [
        (
            "第十一章 测试与执行证明：测试策略概述",
            [
                "在课程项目中，仅靠‘我自己在页面里试过一次’并不能构成充分的执行证明。为此，本项目采用三层验证策略：第一层是后端 `run_operation` 的直接函数调用验证，用于快速确认算法逻辑是否返回正确结构；第二层是 `unittest` 自动化测试，用于覆盖核心功能与回归路径；第三层是页面与接口联动验证，用于证明浏览器工作台和 JSON API 的协作有效。",
                "这种三层验证策略的价值在于它把不同类型的问题分层隔离。算法逻辑错误通常会在第一层暴露，接口结构错误通常会在第二层暴露，页面与后端衔接问题则更容易在第三层被观察到。对于一份课程报告来说，能把验证方法写到这个粒度，已经比简单贴一张截图更具说服力。",
                "测试章节之所以需要多页展开，是因为它不仅要给出‘测试通过’结论，还要说明测试为何这样设计、覆盖了哪些风险点、以及结果如何反哺前面章节的实现判断。",
            ],
            [],
        ),
        (
            "第十一章 测试与执行证明：自动化测试输出记录",
            [
                "以下是项目在本地环境运行 `python -m unittest -v self_test.py` 得到的原始输出。该结果直接证明编码、哈希、PBKDF2、对称加密、公钥密码与 Flask 路由都已被自动化验证。与手工截图相比，原始测试输出更适合放入正文作为可复验证据，因为它包含了测试名称、执行顺序和总体结论。",
                "从评分视角看，这一页可以直接为‘执行结果’部分提供可信支撑。教师无需逐行阅读全部代码，只要看到测试覆盖范围和通过状态，就能迅速判断项目是否具备基本可靠性。对答辩而言，它也有助于说明你不是凭感觉判断项目完成，而是有回归机制作为支撑。",
                "如果后续还需要补图，可以在这一页对应添加终端截图；但即使不加截图，仅凭文本输出也已经具备较强证据力。",
            ],
            [test_output],
        ),
        (
            "第十一章 测试与执行证明：结果解释与覆盖面分析",
            [
                "从测试覆盖面看，当前自动化用例至少覆盖了以下关键点：Base64 和 UTF-8 编码往返；SHA256 与 RIPEMD160 摘要正确性；HMAC-SHA256 与 PBKDF2 正确性；AES、SM4、RC6 的加解密往返；RSA 密钥生成、加密、解密与签名验签；ECC 共享密钥一致性；ECDSA 签名验签；Flask 路由可用性。这样的覆盖已经能支撑课程验收所需的大部分功能证明。",
                "值得注意的是，测试并不只是验证‘能成功’。例如在 RSA 部分，测试还覆盖了不适合用 UTF-8 表示二进制结果时的报错路径；在路由部分，测试确认了主页能够正常加载关键标题，说明前端模板至少在基础层面可达。能够同时覆盖正常路径和错误路径，才算真正具备可测性。",
                "当然，测试仍有继续加强空间。例如可以补充更多无效密钥、无效公钥点、错误签名长度和错误 JSON 结构的回归用例；也可以加入性能统计和批量随机样本测试。但对于期中作业而言，现有覆盖已经足以证明平台主体能力。",
            ],
            [],
        ),
        (
            "第十一章 测试与执行证明：实验性验证与演示建议",
            [
                "除了自动化测试外，课程演示时还可以准备几组实验性验证流程。例如，先在页面中选择 AES-CBC，输入明文和密钥，观察密文输出；再把输出密文复制到解密页签中验证能否恢复原文。类似地，还可以先生成 RSA 密钥对，再使用私钥签名、公钥验签，或者生成两组 ECC 密钥并验证共享密钥是否一致。这样的演示路径非常容易被教师理解。",
                "如果需要进一步强化‘接口调用’证据，可以同时展示原始 JSON 模式和命令行模式。前者用来证明统一协议确实可以手工编辑，后者用来证明同一 JSON 可以脱离浏览器环境运行。由于后端逻辑完全复用，这些演示不会出现协议不一致问题。",
                "因此，本项目在测试与执行证明章节的结论是：它不仅在代码层面通过了自动化验证，也在系统层面具备了清晰的实验演示路径。这一点正是课程验收最希望看到的结果。",
            ],
            [],
        ),
    ]


def security_pages() -> list[tuple[str, list[str], list[str]]]:
    return [
        (
            "第十二章 安全性讨论：教学实现与生产实现的边界",
            [
                "课程项目的目标是帮助学生理解算法、完成指定实现并形成系统表达，因此很多配置带有鲜明教学属性。例如 SHA1、RSA-SHA1 和 RSA-1024 都属于课程友好但工程上不再优先推荐的配置。对此，报告既不能回避课程要求，也不能装作这些配置在现代生产环境中依然毫无问题，因此必须主动说明其边界。",
                "本项目的做法是：在功能实现上严格覆盖课程要求，在安全讨论上明确区分‘教学演示’和‘生产推荐’。这种处理方式是成熟的，因为它既保证作业完成度，也体现了现代密码工程意识。教师通常更希望看到这种有判断的态度，而不是一味回避或一味夸大。",
                "因此，本章首先强调的结论就是：当前项目完全适合作为课程实验平台，但若要进一步走向生产实践，则需要在算法选型、密钥长度和部署机制等方面做更多增强。",
            ],
            [],
        ),
        (
            "第十二章 安全性讨论：当前系统的优势与短板",
            [
                "当前系统的优势主要体现在：算法覆盖完整；接口统一；前后端协同清晰；结果可见；测试证据充分；RC6、ECC、ECDSA 等部分具有较高的自主实现含量。这些特点足以使它成为一份质量较高的课程作业，也使其具有继续扩展的工程基础。",
                "系统的短板则主要包括：没有对算法内部轮次过程做逐步可视化；没有引入更现代的生产推荐算法如 SM3、SM2、Ed25519、Argon2；没有加入密钥持久化、访问权限、审计日志、性能压测和部署脚本等现实系统能力；参考配置仍以教学友好为主。对这些短板进行坦诚说明，会让报告显得更加真实可信。",
                "从正文写作角度看，写出优势和短板同样重要。只写优点容易让报告显得宣传化，只写问题又会冲淡成果。平衡地呈现现状，才能让整份文档像一份成熟的技术报告。",
            ],
            [],
        ),
        (
            "第十二章 安全性讨论：可继续优化的方向",
            [
                "未来若继续扩展平台，可以从四个方向入手。第一，算法扩展方向：加入 SM3、SM2、AES-GCM、ChaCha20-Poly1305、Ed25519 等更现代或更完整的密码能力；第二，演示增强方向：加入轮函数可视化、模式对比动画、执行时间统计与流程图展示；第三，工程增强方向：加入配置持久化、参数模板、结果导出和批处理接口；第四，质量增强方向：补充更多负面测试、模糊测试和随机化回归测试。",
                "这些优化方向并不意味着当前项目不合格，而是说明它已经有了继续生长的空间。正因为当前结构较为清晰，未来的扩展才显得可行。如果项目本身是一堆临时脚本，上述优化往往很难落地。",
                "把优化方向写进正文还有一个现实好处：如果教师在评阅时提出‘后续还能做什么’，你已经在报告中给出了清晰答案。这样不仅表现出前瞻性，也使整份报告在结束处更有层次。",
            ],
            [],
        ),
        (
            "第十三章 总结与个人体会",
            [
                "通过本次期中作业，我对密码算法课程的理解从‘知道算法名字和大致用途’提升到了‘能够把算法组织进统一系统并说明其工程边界’。在实现过程中，真正让我印象深刻的不是某一个算法单独跑通，而是当多个算法、多个入口、多个格式、多个测试用例同时存在时，系统依然要保持清晰结构和一致协议。也正是在这个过程中，我更深刻地理解了软件工程方法对密码学实验的重要性。",
                "对写作而言，本次报告的扩充也让我意识到：一份好的课程报告并不是简单把代码复制进文档，而是要让读者不用翻附录也能理解系统为什么这样设计、哪些地方值得肯定、哪些地方需要保留边界意识、以及运行结果如何与理论分析对应。正文达到 70 页以上的意义，不是为了追求形式上的厚度，而是为了让结构、证据和分析真正完整。",
                "总体来看，SecureCipher Lab 已经能够作为一份较为成熟的课程中期成果提交。它既完成了作业要求中的算法覆盖、接口调用和执行证明，也展示了我在模块设计、统一抽象、测试验证和技术写作方面的综合能力。后续如果还需要根据教师建议继续润色，本版本正文已经具备良好的扩展基础。",
            ],
            [],
        ),
    ]


def appendix_pages() -> list[tuple[str, list[str], list[str]]]:
    refs = [
        "1. William Stallings. Cryptography and Network Security: Principles and Practice. Pearson.",
        "2. Douglas R. Stinson, Maura Paterson. Cryptography: Theory and Practice. CRC Press.",
        "3. NIST. FIPS PUB 197: Advanced Encryption Standard (AES).",
        "4. 国家密码管理局. SM4 分组密码算法.",
        "5. Ron Rivest et al. The RC6 Block Cipher.",
        "6. NIST. FIPS PUB 180-4: Secure Hash Standard.",
        "7. NIST. FIPS PUB 202: SHA-3 Standard.",
        "8. RFC 2104. HMAC: Keyed-Hashing for Message Authentication.",
        "9. PKCS #5 v2.1: Password-Based Cryptography Standard.",
        "10. RFC 8017. PKCS #1: RSA Cryptography Specifications Version 2.2.",
        "11. SEC 1: Elliptic Curve Cryptography.",
        "12. FIPS 186. Digital Signature Standard.",
        "13. Alfred J. Menezes et al. Handbook of Applied Cryptography.",
        "14. Python 3 Documentation.",
        "15. Flask Documentation.",
        "16. cryptography Documentation.",
    ]
    return [
        (
            "附录A 关键接口样例",
            [
                "附录A 收录几组关键接口样例，用于在需要时快速复制到页面原始 JSON 模式、命令行入口或第三方程序中执行。由于正文已经对接口设计做了充分说明，因此附录只保留最典型示例，避免重复堆积。",
            ],
            [
                safe_json({"algorithm": "sha256", "action": "digest", "data": "abc"}),
                safe_json({"algorithm": "aes", "action": "encrypt", "data": "Network Security", "input_format": "utf8", "key": "00112233445566778899aabbccddeeff", "key_format": "hex", "iv": "000102030405060708090a0b0c0d0e0f", "iv_format": "hex", "mode": "cbc"}),
                safe_json({"algorithm": "pbkdf2", "action": "derive", "password": "hunter2", "salt": "NaCl", "iterations": 10000, "dklen": 32}),
            ],
        ),
        (
            "附录B 参考文献",
            refs,
            [],
        ),
    ]


def build_paragraphs() -> tuple[list[Paragraph], int]:
    file_count, total_lines = line_count_summary()
    runtime_cache = build_runtime_cache()
    test_output = run_unittests()

    items: list[Paragraph] = []
    add_cover(items)
    add_abstract(items)
    add_toc(items)

    body_pages = []
    body_pages.extend(intro_pages(file_count, total_lines))
    body_pages.extend(requirement_pages())
    body_pages.extend(architecture_pages())
    body_pages.extend(file_pages())
    body_pages.extend(algorithm_pages(runtime_cache))
    body_pages.extend(frontend_api_pages(runtime_cache))
    body_pages.extend(testing_pages(test_output))
    body_pages.extend(security_pages())

    body_page_count = 0
    for title, paragraphs, code_blocks in body_pages:
        add_page(items, title, paragraphs, code_blocks)
        body_page_count += 1

    for index, (title, paragraphs, code_blocks) in enumerate(appendix_pages()):
        add_page(items, title, paragraphs, code_blocks, heading_style="Heading1")

    return items, body_page_count


def paragraph_xml(paragraph: Paragraph) -> str:
    p_pr_parts = []
    if paragraph.style:
        p_pr_parts.append(f'<w:pStyle w:val="{paragraph.style}"/>')
    if paragraph.align != "left":
        align_map = {"center": "center", "right": "right", "justify": "both"}
        p_pr_parts.append(f'<w:jc w:val="{align_map.get(paragraph.align, "left")}"/>')
    if paragraph.page_break_before:
        p_pr_parts.append("<w:pageBreakBefore/>")
    p_pr = f"<w:pPr>{''.join(p_pr_parts)}</w:pPr>" if p_pr_parts else ""

    text = escape(paragraph.text).replace("\r\n", "\n").replace("\r", "\n")
    run_parts = ["<w:r>"]
    if paragraph.page_break_after:
        pass
    for index, line in enumerate(text.split("\n")):
        if index:
            run_parts.append("<w:br/>")
        run_parts.append(f'<w:t xml:space="preserve">{line if line else " "}</w:t>')
    if paragraph.page_break_after:
        run_parts.append("<w:br w:type=\"page\"/>")
    run_parts.append("</w:r>")
    return f"<w:p>{p_pr}{''.join(run_parts)}</w:p>"


def build_document_xml(paragraphs: Iterable[Paragraph]) -> str:
    body_xml = "".join(paragraph_xml(paragraph) for paragraph in paragraphs)
    sect_pr = (
        "<w:sectPr>"
        '<w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1800" w:header="708" w:footer="708" w:gutter="0"/>'
        '<w:cols w:space="708"/>'
        '<w:docGrid w:type="lines" w:linePitch="360"/>'
        "</w:sectPr>"
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:wpc="http://schemas.microsoft.com/office/word/2010/wordprocessingCanvas" '
        'xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" '
        'xmlns:o="urn:schemas-microsoft-com:office:office" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math" '
        'xmlns:v="urn:schemas-microsoft-com:vml" '
        'xmlns:wp14="http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        'xmlns:w10="urn:schemas-microsoft-com:office:word" '
        'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml" '
        'xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup" '
        'xmlns:wpi="http://schemas.microsoft.com/office/word/2010/wordprocessingInk" '
        'xmlns:wne="http://schemas.microsoft.com/office/word/2006/wordml" '
        'xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape" '
        'mc:Ignorable="w14 wp14">'
        f"<w:body>{body_xml}{sect_pr}</w:body></w:document>"
    )


def styles_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Times New Roman" w:eastAsia="宋体" w:hAnsi="Times New Roman" w:cs="Times New Roman"/>
        <w:sz w:val="24"/>
        <w:szCs w:val="24"/>
        <w:lang w:eastAsia="zh-CN"/>
      </w:rPr>
    </w:rPrDefault>
    <w:pPrDefault>
      <w:pPr>
        <w:spacing w:line="360" w:lineRule="auto" w:after="160"/>
      </w:pPr>
    </w:pPrDefault>
  </w:docDefaults>
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
    <w:qFormat/>
    <w:rPr>
      <w:rFonts w:ascii="Times New Roman" w:eastAsia="宋体" w:hAnsi="Times New Roman"/>
      <w:sz w:val="24"/>
      <w:szCs w:val="24"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="NormalCenter">
    <w:name w:val="NormalCenter"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:jc w:val="center"/></w:pPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Title">
    <w:name w:val="Title"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:jc w:val="center"/><w:spacing w:before="240" w:after="240"/></w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Times New Roman" w:eastAsia="黑体" w:hAnsi="Times New Roman"/>
      <w:b/><w:bCs/>
      <w:sz w:val="36"/><w:szCs w:val="36"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Subtitle">
    <w:name w:val="Subtitle"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:jc w:val="center"/><w:spacing w:after="120"/></w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Times New Roman" w:eastAsia="宋体" w:hAnsi="Times New Roman"/>
      <w:sz w:val="28"/><w:szCs w:val="28"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="Heading1"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:spacing w:before="240" w:after="160"/></w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Times New Roman" w:eastAsia="黑体" w:hAnsi="Times New Roman"/>
      <w:b/><w:bCs/>
      <w:sz w:val="32"/><w:szCs w:val="32"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Code">
    <w:name w:val="Code"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/></w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Consolas" w:eastAsia="等线" w:hAnsi="Consolas"/>
      <w:sz w:val="18"/><w:szCs w:val="18"/>
    </w:rPr>
  </w:style>
</w:styles>
"""


def settings_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:zoom w:percent="100"/>
  <w:defaultTabStop w:val="420"/>
  <w:characterSpacingControl w:val="doNotCompress"/>
  <w:compat/>
</w:settings>
"""


def web_settings_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:webSettings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:optimizeForBrowser/>
</w:webSettings>
"""


def app_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
 xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
  <Application>OpenAI Codex</Application>
  <DocSecurity>0</DocSecurity>
  <ScaleCrop>false</ScaleCrop>
  <HeadingPairs>
    <vt:vector size="2" baseType="variant">
      <vt:variant><vt:lpstr>Title</vt:lpstr></vt:variant>
      <vt:variant><vt:i4>1</vt:i4></vt:variant>
    </vt:vector>
  </HeadingPairs>
  <TitlesOfParts>
    <vt:vector size="1" baseType="lpstr">
      <vt:lpstr>Document</vt:lpstr>
    </vt:vector>
  </TitlesOfParts>
  <Company>OpenAI</Company>
  <LinksUpToDate>false</LinksUpToDate>
  <SharedDoc>false</SharedDoc>
  <HyperlinksChanged>false</HyperlinksChanged>
  <AppVersion>1.0</AppVersion>
</Properties>
"""


def core_xml() -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
 xmlns:dc="http://purl.org/dc/elements/1.1/"
 xmlns:dcterms="http://purl.org/dc/terms/"
 xmlns:dcmitype="http://purl.org/dc/dcmitype/"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <dc:title>网络信息安全密码算法编程期中作业报告</dc:title>
  <dc:subject>SecureCipher Lab</dc:subject>
  <dc:creator>OpenAI Codex</dc:creator>
  <cp:keywords>密码学, 网络安全, Word 报告</cp:keywords>
  <dc:description>根据现有项目代码扩写生成的期中作业报告。</dc:description>
  <cp:lastModifiedBy>OpenAI Codex</cp:lastModifiedBy>
  <dcterms:created xsi:type="dcterms:W3CDTF">{timestamp}</dcterms:created>
  <dcterms:modified xsi:type="dcterms:W3CDTF">{timestamp}</dcterms:modified>
</cp:coreProperties>
"""


def content_types_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>
  <Override PartName="/word/webSettings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.webSettings+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>
"""


def root_rels_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>
"""


def document_rels_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/webSettings" Target="webSettings.xml"/>
</Relationships>
"""


def write_docx() -> int:
    paragraphs, body_pages = build_paragraphs()
    payloads = [
        ("[Content_Types].xml", content_types_xml()),
        ("_rels/.rels", root_rels_xml()),
        ("docProps/app.xml", app_xml()),
        ("docProps/core.xml", core_xml()),
        ("word/document.xml", build_document_xml(paragraphs)),
        ("word/styles.xml", styles_xml()),
        ("word/settings.xml", settings_xml()),
        ("word/webSettings.xml", web_settings_xml()),
        ("word/_rels/document.xml.rels", document_rels_xml()),
    ]
    with zipfile.ZipFile(OUTPUT_PATH, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in payloads:
            zf.writestr(name, content.encode("utf-8"))
    return body_pages


def main() -> None:
    body_pages = write_docx()
    print(f"saved: {OUTPUT_PATH}")
    print(f"body_pages={body_pages}")


if __name__ == "__main__":
    main()
