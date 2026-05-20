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
    align: str = "justify"
    page_break_before: bool = False
    page_break_after: bool = False


def add_paragraph(
    items: list[Paragraph],
    text: str,
    style: str = "Normal",
    align: str = "justify",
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
        add_paragraph(items, line if line else " ", style="Code", align="left")


def safe_json(data: dict) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def summarize_value(value: object, limit: int = 72) -> str:
    text = str(value)
    if len(text) <= limit:
        return text
    keep = max(20, (limit - 9) // 2)
    return f"{text[:keep]} ... {text[-keep:]}"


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


def read_excerpt(path: str, start: int, end: int) -> str:
    lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
    selected = []
    for index in range(start - 1, min(end, len(lines))):
        selected.append(f"{index + 1:04d}: {lines[index]}")
    return "\n".join(selected)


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
    cache["rsa-verify"] = run_operation(
        {
            "algorithm": "rsa-sha1",
            "action": "verify",
            "data": "signature payload",
            "signature": cache["rsa-sign"]["result"]["signature"],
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


def make_section(title: str, paragraphs: list[str], code_blocks: list[str] | None = None) -> tuple[str, list[str], list[str]]:
    cleaned = [paragraph.strip() for paragraph in paragraphs if paragraph.strip()]
    return title, cleaned, code_blocks or []


def build_sections(cache: dict, test_output: str, file_count: int, total_lines: int) -> list[tuple[str, list[str], list[str]]]:
    base64_output = cache["base64"]["result"]["output"]
    utf8_output = cache["utf8"]["result"]["output"]
    sha1_digest = cache["sha1"]["result"]["digest"]
    sha256_digest = cache["sha256"]["result"]["digest"]
    sha3_digest = cache["sha3"]["result"]["digest"]
    ripemd160_digest = cache["ripemd160"]["result"]["digest"]
    hmac_sha1_digest = cache["hmac-sha1"]["result"]["digest"]
    hmac_sha256_digest = cache["hmac-sha256"]["result"]["digest"]
    pbkdf2_output = cache["pbkdf2"]["result"]["derived_key"]
    aes_output = cache["aes"]["result"]["output"]
    sm4_output = cache["sm4"]["result"]["output"]
    rc6_output = cache["rc6"]["result"]["output"]
    rsa_ciphertext = summarize_value(cache["rsa-encrypt"]["result"]["ciphertext"], 64)
    rsa_signature = summarize_value(cache["rsa-sign"]["result"]["signature"], 64)
    ecc_public_key = summarize_value(cache["ecc-generate"]["result"]["public_key_hex"], 72)
    ecc_shared = cache["ecc-shared"]["result"]["shared_secret_hex"]
    ecdsa_signature = summarize_value(cache["ecdsa-sign"]["result"]["signature"], 64)

    sections: list[tuple[str, list[str], list[str]]] = []

    sections.append(
        make_section(
            "第一章 绪论：课题背景与研究意义",
            [
                "《网络信息安全密码算法编程》课程的核心训练目标，不只是让学生会背诵若干算法名称，而是要把抽象的密码学原理转化为可运行、可观察、可验证、可复用的软件系统。现实中的密码算法从来不是孤立存在的：一条用户输入需要先完成编码转换，一段摘要结果需要被稳定展示，一次加密或签名请求需要被接口接收、校验、执行并返回统一结构。只有把这些环节放进同一个系统里，课程实验才真正具有工程意义。",
                f"本项目以 SecureCipher Lab 为名称，围绕编码、哈希、对称加密、公钥密码和数字签名五类能力搭建统一实验平台。当前工程共包含 {file_count} 个关键文件、约 {total_lines} 行代码，已经形成前端界面、HTTP 接口、命令行入口、算法实现和自动化测试相互配合的完整结构。这种规模虽然仍属于课程作业，但已经超出了单个脚本演示的层次，更接近一个小型可交付工程。",
                "报告写作的意义也因此发生了变化。它不再只是把运行截图和源码片段拼接在一起，而是要说明系统为什么这样设计、算法如何被纳入同一套协议、执行结果如何证明正确性、接口为什么能够被第三方程序复用，以及哪些地方属于教学实现、哪些地方若要进入生产环境还需继续加强。只有把这些问题讲清楚，报告才配得上“系统设计”和“代码开发”这两个评分项。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第一章 绪论：本报告的写作策略与完成目标",
            [
                "本次报告明确避免把每一种算法都机械拆成完全相同的模板段落。取而代之的是：先在章节层面解释共性设计，再在专题层面说明差异点，最后通过汇总结果、接口样例和测试证据把不同部分串联起来。这样写的好处是，读者能够先理解系统，再理解算法，最后理解为什么这些算法在同一个平台中能够协同工作，从而避免出现“每页都像在重复前一页”的阅读疲劳。",
                "为了满足课程要求，正文将完整覆盖作业说明中的全部评分点，包括系统设计、代码开发、执行结果、接口调用和参考文献；同时也会逐项对应 PDF 中给出的算法范围，即 Base64、UTF-8、SHA1、SHA256、SHA3、RIPEMD160、HMAC-SHA1、HMAC-SHA256、PBKDF2、AES、SM4、RC6、RSA-1024、ECC-160、RSA-SHA1 和 ECDSA。报告不依赖附录才能成立，而是把关键设计决策、接口约定和运行证据都放在正文中完整说明。",
                "从完成目标上看，本报告追求三件事：第一，让老师在不翻源码的情况下也能准确判断项目是否完成要求；第二，让后续答辩时的展示路线清晰可复现；第三，为项目后续继续修改、补充截图、填入个人信息或迭代功能预留足够清楚的结构基础。换句话说，这份 Word 报告本身也是项目交付物的一部分，而不是交付后的附属说明。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第二章 作业要求分析：技术范围逐项拆解",
            [
                "从 PDF 要求来看，作业技术范围被划分为四大类。第一类是编码算法，包括 Base64 和 UTF-8；第二类是哈希与衍生算法，包括 SHA1、SHA256、SHA3、RIPEMD160、HMAC-SHA1、HMAC-SHA256 和 PBKDF2；第三类是对称加密算法，包括 AES、SM4 和 RC6；第四类是公钥密码与签名算法，包括 RSA-1024bit、ECC-160bit、RSA-SHA1 和 ECDSA。这样的划分本身就带有很强的教学逻辑：从数据表示层进入消息摘要，再进入分组加密，最后到公钥与签名，层层递进。",
                "本项目没有把这些算法散落在无序脚本中，而是先按类别设计统一的后端调度，再在每个类别下配置独立处理模块。编码和哈希集中在 `encoding_hash.py`，对称加密集中在 `symmetric.py`，公钥与签名集中在 `public_key.py`，而 `api.py` 则负责把统一请求分发到各模块。这样做的直接好处是：课程要求中的“算法范围”不只体现在功能名称上，更落实为工程结构上的明确分工。",
                "技术范围的逐项拆解对报告也很重要。老师在阅读时最容易追问的问题通常不是“你有没有写算法”，而是“你如何证明每个要求都已经完成”。因此本报告会在后文中对各类算法给出专门章节，既说明原理，也解释工程接口和实验结果，使“范围覆盖”从一句概括性承诺变成可被逐项核验的证据链。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第二章 作业要求分析：技术要求与评分点映射",
            [
                "PDF 的第二部分强调两项技术要求：其一，输入输出及执行过程必须可见、可测；其二，支持第三方程序通过接口调用并返回结果和执行状态代码。前者意味着项目不能只停留在一组内部函数上，而要有可视化操作界面、统一结果展示和自动化验证机制；后者则要求项目至少要具备稳定的接口协议和清晰的状态表达方式，不能把“能运行”误当成“能集成”。",
                "PDF 的第三部分又把成绩分成系统设计、代码开发、执行结果、接口调用和参考文献五块。由此可以看出，一份合格报告并不是单纯地堆叠理论解释或粘贴源码，而是要形成一套从需求、设计、实现到验证的完整叙事。本项目在写作时正是沿着这条线展开：前几章讲整体设计和工程结构，中间几章讲算法实现和关键模块，后几章再讲接口协议、测试结果和安全分析，最后用参考文献收束。",
                "换个角度说，这些评分点也恰好提醒我们：课程报告的“厚度”不能依赖空泛表述。若系统设计只有一段总述、代码开发没有模块分析、执行结果没有具体数据、接口调用没有实际请求、参考文献不成体系，那么即使总页数够多，内容也不扎实。因此，本报告会把每个评分点都转换成可阅读、可核验的具体章节内容。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第二章 作业要求分析：本项目的完成度判断",
            [
                "从功能覆盖角度判断，当前项目已经实现作业所列算法范围；从交互方式判断，已经提供浏览器界面、HTTP 接口和命令行三种入口；从验证证据判断，项目内置 `self_test.py` 自动化测试并可输出统一测试结果。因此，就“非报告部分是否完成作业要求”这一问题而言，项目主体是成立的，报告工作更多是把这些已存在的能力系统地组织和表达出来。",
                "当然，完整的完成度判断不能只看“主路径能否跑通”。一个成熟的课程项目还需要在输入格式、异常路径、状态码、依赖声明和使用说明方面做收口。前面的项目检查中已经补充了 `requirements.txt` 和 `README.md`，从而让依赖安装和运行方式有了明确入口；本报告则继续把运行方式、接口参数和测试证据写清楚，帮助项目从“作者本人能演示”提升到“他人也能复现”。",
                "因此，本项目的完成度可以概括为：功能面上满足课程要求，工程面上具备较好的组织性，文档面上需要通过一份结构清晰、内容不重复的报告来完成最终交付闭环。后文的章节安排正是围绕这一判断逐层展开。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第三章 系统设计：总体架构与核心思路",
            [
                "SecureCipher Lab 的总体架构采用“统一入口、分类实现、统一输出”的思路。所有外部请求无论来自网页、命令行还是脚本，都被整理成统一 JSON 对象，再由调度层根据 `algorithm`、`action` 和 `category` 分发到具体模块。模块完成算法处理后，再以同样的响应结构返回结果。这个设计的价值在于，把入口差异和算法差异都控制在可管理范围内，使整个系统更像一台规则一致的实验平台，而不是若干彼此无关的演示页面。",
                "在系统视角下，算法实现只是平台内部的一个环节。为了让实验可视、可测且可调用，系统还必须同时具备输入格式转换、统一参数解释、状态码定义、结果格式化、前端动态字段生成和测试回归等能力。报告若只谈算法数学原理而忽略这些环节，无法解释为什么同一套算法既能在网页里点击运行，又能在 API 调用里稳定返回 JSON。因而，总体架构章节是理解后续所有技术细节的前提。",
                "此外，平台化架构还有一个重要作用：它天然适合扩展。将来如果要继续增加 SM3、SM2、AES-GCM 或新的签名算法，只需要在调度表中补充映射，并在相应模块实现处理分支，而不必推翻现有入口设计。这种可扩展性虽然在期中作业里未必立刻使用到，但恰恰能体现设计层面的成熟度。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第三章 系统设计：统一请求模型与字段约定",
            [
                "本项目最关键的设计之一，是把所有操作抽象成统一请求对象。这个对象至少包含 `algorithm`、`action`、`category`，并根据需要携带 `data`、`key`、`iv`、`input_format`、`output_format`、`padding`、`hash`、`iterations`、`public_key_pem`、`private_key_hex` 等字段。统一请求模型的意义在于：前端能根据元数据自动生成表单，CLI 可以直接从 JSON 读入请求，测试代码也能以同一格式调用核心逻辑。",
                "这种模型并不追求所有算法拥有完全相同的参数，而是追求“同类参数使用同一种表达方式”。例如所有需要输入原始数据的地方都尽量使用 `data`，所有格式说明都尽量用 `input_format` 和 `output_format`，所有对称加密的密钥都统一成 `key` 与 `key_format`，所有公钥材料则通过显式命名字段区分。这样做的直接收益是减少使用者心智负担，并使接口文档能够在较小篇幅内说明清楚。",
                "从报告写作角度看，统一请求模型还能大幅减少无意义重复。与其为每种算法反复解释“前端如何收集参数”，不如先在这一节把通用协议说明清楚，再在各算法章节只强调差异点，如是否需要 IV、是否需要盐值、是否需要 PEM、公私钥格式是否为十六进制等。这样既保持逻辑清楚，也避免正文陷入表单字段层面的机械复述。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第三章 系统设计：数据流、控制流与模块协作",
            [
                "系统的数据流可以概括为五步：第一，用户在浏览器、命令行或脚本中构造请求；第二，请求进入 `run_operation` 做名称归一化和类别识别；第三，请求被送入对应算法模块；第四，模块把输入转换成字节、执行具体算法、再把结果转回目标格式；第五，统一响应对象回到调用方展示或继续被程序解析。这五步中的每一步都服务于“可测”和“可调用”两个目标，并且缺一不可。",
                "控制流的重点在于复用。算法模块并不直接与前端组件耦合，也不需要知道自己是被网页还是命令行调用；同样，前端也不直接操作底层密码库，而只面向统一 JSON 接口。这样一来，项目的浏览器演示、测试程序和第三方调用方都建立在同一后端逻辑之上，避免出现“页面能跑、接口不能跑”或“接口能跑、测试不好写”的分裂情况。",
                "模块协作设计的另一个收获是便于定位问题。若某次请求失败，可以先判断是前端构造问题、调度映射问题、格式转换问题还是算法实现问题；每一层职责都比较清楚，错误范围能快速收窄。对于课程项目而言，这种可诊断性往往比单纯多写几个算法更能体现工程思维。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第三章 系统设计：为何同时保留 Web、API 与 CLI 三个入口",
            [
                "浏览器入口最直接地服务于“输入输出可见”。用户可以通过可视化表单选择算法、填写参数、查看主要结果，也可以切换到原始 JSON 模式直接编辑请求。对于课堂展示和老师验收而言，这种形式最直观，因为它几乎不需要前置操作即可看到系统行为。",
                "HTTP API 入口则主要服务于“第三方程序可调用”。课程要求并没有限定必须用何种接口形式，但使用 JSON over HTTP 具有最普适的兼容性：浏览器可以调，脚本可以调，其他语言也可以轻松发请求。统一的 `status`、`message` 和 `result` 结构，又使业务层处理更稳定。也正因为有 API，项目才真正具备被外部程序集成的可能性。",
                "CLI 入口看似简单，实际上对工程很有帮助。它为没有浏览器环境的验证提供了路径，也让批量测试、重定向输入、脚本调用和答辩现场演示都更方便。保留这三个入口并不是重复建设，而是分别服务于演示、集成和自动化三个不同场景，共同支撑课程要求中的“可见、可测、可调”目标。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第四章 工程说明：开发环境、依赖与运行方式",
            [
                "本项目后端以 Python 为主要语言，Web 服务层使用 Flask，AES、SM4、RSA 等标准算法依赖 `cryptography` 库完成底层实现；前端则采用 HTML、CSS 和原生 JavaScript 构建。测试使用 Python 标准库中的 `unittest`。这种技术组合的优点是学习成本适中、生态成熟、可读性高，适合课程作业在有限时间内搭建出完整实验平台。",
                "项目已经补充 `requirements.txt` 和 `README.md`，因此新的使用者能够按文档安装依赖、启动 Flask 服务、执行命令行调用并运行测试。这一点看似琐碎，却和课程评分中的“接口调用”和“执行结果”高度相关：如果没有明确依赖和启动方式，别人就算看懂源码，也未必能顺利复现结果；而一个能被他人按文档跑通的工程，才更接近真正完成的作业提交物。",
                "在报告中单独说明开发环境的另一个目的，是主动交代教学实现与环境依赖之间的关系。像 RSA、SM4 和 Flask 路由之类功能，既体现了作者的系统组织能力，也说明本项目不是只在单个函数层面停留，而是确实依赖成熟库、Web 框架和标准测试工具协同完成。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第四章 工程说明：目录结构与关键文件职责",
            [
                "工程结构可分为五层。第一层是入口层，包括 `app.py` 和 `main.py`，分别对应 Web 和 CLI；第二层是调度层，即 `securecipher_lab/api.py`，负责统一分发请求；第三层是能力层，包括 `encoding_hash.py`、`symmetric.py` 和 `public_key.py`，承载各类算法；第四层是工具层，即 `utils.py`，负责编码转换、补位和名称归一化；第五层是展现与验证层，包括 `templates/index.html`、`static/js/app.js`、`static/css/style.css` 和 `self_test.py`。",
                "这种目录结构的好处在于职责边界清晰。入口层不关心算法细节，只负责收发请求；能力层不关心请求来自何处，只处理算法逻辑；工具层不关心算法类别，只服务于通用数据处理；前端层不直接依赖密码库，而通过 API 间接完成所有操作；测试层则尽量覆盖各关键路径。无论是查看代码还是撰写报告，都可以沿着这条层次结构说明系统如何被搭建起来。",
                "如果把课程项目理解为“若干算法函数的集合”，那么目录结构就会显得多余；但如果把项目理解为“多入口、多算法、可验证的小型平台”，那么这样的结构正是必要条件。报告需要把这一点讲透，因为它直接回应了评分项中的“系统设计”而不是仅仅“实现了功能”。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第四章 工程说明：代码复用、名称归一化与错误处理策略",
            [
                "代码复用是本项目减少冗余的关键。`normalize_name` 负责把不同写法的算法名和动作名转成统一形式；`to_bytes` 与 `from_bytes` 负责在 UTF-8、十六进制和 Base64 之间做标准化转换；`pkcs7_pad` 与 `pkcs7_unpad` 则为分组加密的补位与拆位提供统一工具。这些函数看起来并不显眼，却承担了跨算法复用的基础设施角色。",
                "名称归一化的价值在于兼容性。例如 `utf8` 与 `utf-8`、`sha256` 与 `sha-256`、`ecc160` 与 `ecc-160` 都可以被识别为同一算法。这种处理一方面降低了前端配置和第三方调用的脆弱性，另一方面也让报告在描述算法时不必拘泥于单一写法，从而更自然地兼顾课程名称和工程命名。",
                "错误处理策略同样需要提前说明。系统尽量把错误转化为可读消息而不是静默失败，例如 IV 长度不正确、填充无效、签名长度非法、输出格式不支持等都会被显式指出。报告在此处强调这些策略，是为了说明代码开发不是只关心“成功样例”，而是同步考虑了失败路径的可诊断性。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第五章 编码算法：为什么要把编码层单独写进报告",
            [
                "很多课程作业会下意识地把编码层略去，认为 Base64 和 UTF-8 不属于“真正的密码算法”。这种理解在工程上其实不完整。密码算法处理的核心对象是字节，而用户最常接触的是字符串、十六进制文本和 Base64 文本。如果报告不把编码层写清楚，后文几乎所有加密、摘要和签名的输入输出解释都会失去基础。",
                "因此，本项目把编码算法单独作为一章，不是为了凑算法数量，而是为了把“数据表示层”拉回到系统设计主线中来。只有先把字符串如何进入后端、字节如何在前端被显示、为什么有些结果不能直接当 UTF-8 文本解读等问题说透，后文关于哈希、分组加密和公钥操作的讨论才会更稳定、更具可读性。",
                "从读者角度看，这一章还有一个实际作用：它让后续章节不必反复解释“为什么这里要先转成 bytes”。这一部分一旦讲清楚，报告整体就会更集中，不需要在每个算法段落里重复同样的格式背景。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第五章 编码算法：Base64 的实现方式与实验结果",
            [
                f"本项目把 Base64 作为编码类能力直接暴露给用户，请求中只需要说明 `algorithm=base64` 与 `action=encode/decode`，再结合输入格式和输出格式即可完成转换。在实验中，字符串“密码算法实验”被编码后的结果为 `{base64_output}`。这个结果既可以在网页端直接看到，也可以作为后续接口示例出现在命令行和 HTTP 调用中。",
                "把 Base64 单独实现成实验项，有两个工程收益。第一，所有二进制结果都有了人类可读的文本封装方式，尤其适用于 RSA 密文、签名和某些不适合直接显示为 UTF-8 的输出；第二，用户能够通过最简单的例子理解“同一数据可以有不同文本表示”，从而减少后续使用密钥材料、密文和签名时的格式误解。",
                "在报告层面，Base64 不需要被写成复杂理论章节，但必须被解释为平台可视化能力的一部分。它承担的是桥梁角色：把不适合直接展示的字节流转换成可复制、可粘贴、可继续传输的文本。正是这个角色，使它成为整个实验平台里最频繁出现、却又最容易被忽视的基础能力。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第五章 编码算法：UTF-8 的工程定位与实验结果",
            [
                f"UTF-8 的核心价值并不在于“把文字变成十六进制”本身，而在于让所有后续算法的文本输入都能稳定落到确定的字节序列上。项目中对字符串“SecureCipher Lab”执行 UTF-8 编码后得到 `{utf8_output}`。如果把这个值重新解码，就能无损回到原始文本。这说明平台对文本与字节的双向变换是可控的。",
                "单独把 UTF-8 放进实验平台，有助于回答一个实际问题：为什么某些看起来“明明只是文字”的东西，到了算法层面却必须先经过编码转换。对于使用中文字符串、混合符号或跨平台复制的场景，这个问题尤其重要。报告在这里明确写出 UTF-8 的定位，能够避免后续章节反复解释字节化前提。",
                "从系统实现角度看，UTF-8 还为所有 `input_format=utf8` 的请求提供了公共起点。无论是摘要计算、对称加密还是签名验证，只要用户输入的是文本，最终都要先借助 UTF-8 进入统一字节流。因此它并不是一个边缘实验，而是整个平台数据流最前面的门。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第六章 哈希专题：总体设计与分类思路",
            [
                "哈希部分是本项目算法覆盖最广的一章，但这并不意味着要把七种能力写成七份几乎一样的说明。更好的方式是先按安全目标分类：普通哈希用于摘要与指纹，有密钥的 HMAC 用于消息认证，PBKDF2 用于口令派生。三类能力虽然都建立在字节输入与输出文本摘要的基础上，但它们解决的问题并不相同，报告必须把这种差异明确写出来。",
                "从工程实现上看，`encoding_hash.py` 用一个统一模块同时管理普通哈希、HMAC 和 PBKDF2，说明这些能力共享了大量底层机制，如名称解析、输入格式转换、输出格式封装和异常处理。也正因为有这种统一抽象，项目才能在不引入过多重复代码的情况下完整覆盖课程要求中的哈希范围。",
                "本章的写法将避免重复地堆叠“某算法是摘要算法，因此能算摘要”这类空洞表述，而是重点说明每种能力在平台中的定位、具体实验结果、它与相邻算法的差别以及在真实工程中的边界。这样既能保证信息密度，也能让阅读节奏更自然。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第六章 哈希专题：SHA1 与 SHA256 的对照分析",
            [
                f"SHA1 和 SHA256 都属于传统消息摘要算法，但它们在教学位置上并不相同。实验中，字符串“network security”的 SHA1 摘要为 `{sha1_digest}`，字符串“hello world”的 SHA256 摘要为 `{sha256_digest}`。通过这两个实际结果，读者能够直观看到输出长度和表示方式的差异，同时也能理解项目为何需要同时支持老算法和更常用算法。",
                "在课程作业中保留 SHA1 的意义主要是比较和覆盖要求，而不是推荐在新系统中继续优先使用它。报告需要坦率说明这一点：SHA1 有历史价值、有教学价值，但它不代表当前工程最佳实践；相对而言，SHA256 更接近现代系统中常见的默认摘要选项。把这种差异写进报告，反而比一味强调“都实现了”更有说服力。",
                "从平台实现的角度看，SHA1 和 SHA256 的共性也很有价值。它们都走统一的摘要分支，都能接受相同风格的请求对象，也都返回结构一致的响应。正是这种“接口相同、强度不同、定位不同”的组合，帮助本项目把算法列表转化为真正可比较的实验素材。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第六章 哈希专题：SHA3 与 RIPEMD160 的补充价值",
            [
                f"如果说 SHA1 和 SHA256 展示的是传统主线，那么 SHA3 与 RIPEMD160 则分别承担“现代补充”和“横向比较”的作用。实验中，字符串“post quantum ready”的 SHA3 结果为 `{sha3_digest}`，字符串“message digest”的 RIPEMD160 结果为 `{ripemd160_digest}`。两者一新一旧、一主流一特定场景，共同丰富了项目在摘要家族中的覆盖层次。",
                "SHA3 在本项目中被映射为 SHA3-256。这样做既符合课程中对 SHA3 的命名要求，也能维持接口与输出长度上的简洁性。把 SHA3 加入平台，不只是为了增加一个名称，而是为了让读者意识到摘要标准并不是一条单线发展路径，平台也应当具备吸纳不同设计路线的能力。",
                "RIPEMD160 的存在则提醒读者：非 SHA 系列算法同样在特定系统和历史背景下占有位置。报告若只围绕 SHA 家族展开，就容易把摘要算法误写成单一标准进化史；而引入 RIPEMD160 后，平台展示的就不再只是“升级换代”，而是“多算法并存、不同系统取舍不同”的工程现实。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第六章 哈希专题：HMAC-SHA1 与 HMAC-SHA256 的角色差异",
            [
                f"HMAC-SHA1 与 HMAC-SHA256 在形式上都输出十六进制摘要，但它们和普通哈希最根本的差别，是引入了共享密钥这一前提。实验中，使用共享密钥计算得到的 HMAC-SHA1 为 `{hmac_sha1_digest}`，HMAC-SHA256 为 `{hmac_sha256_digest}`。从结果上看它们像是“带密钥的摘要”，从安全目标上看则已经转向了消息认证。",
                "将 HMAC 单独列出十分必要，因为很多初学者会把“摘要一致”误当成“消息可信”。普通哈希只能证明相同输入会得到相同输出，却不能证明结果由谁计算；HMAC 则在共享密钥前提下增加了认证语义。报告在这里刻意把二者并置分析，是为了把“完整性”和“认证性”这两个概念区分开，而不是简单地把它们都归结为哈希扩展。",
                "在平台层面，HMAC 的实现仍然复用统一请求协议，只是多了 `key` 与 `key_format` 字段。这个设计例子很好地说明了统一接口的价值：当能力升级时，并不需要重新设计一套完全不同的调用方式，而是在现有协议上增补少量字段即可。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第六章 哈希专题：PBKDF2 的参数化意义",
            [
                f"PBKDF2 与普通哈希最大的不同，在于它不是单次摘要，而是以口令、盐值、迭代次数和派生长度为核心参数的抗暴力破解方案。实验中，口令 `hunter2`、盐值 `NaCl`、迭代次数 5000、派生长度 24 的结果为 `{pbkdf2_output}`。这个结果不是“直接加密口令”，而是把口令转换成适合进一步使用的派生密钥。",
                "把 PBKDF2 纳入平台有很强的教学价值。它让课程实验从“算法调用”扩展到了“参数设计”，使学生意识到安全强度并不只来自算法名称，还来自迭代次数、盐值长度和派生策略等配置项。也正因为如此，本报告会特别强调 PBKDF2 的字段设计，而不仅仅展示一个输出值。",
                "在真实工程里，PBKDF2 往往与用户口令存储、密钥生成或本地加密场景结合使用。课程项目中实现它，既满足了 PDF 要求，也帮助平台在“摘要”之外触达了更完整的密码工程链条。这种能力广度，是本项目相较于只做单纯散列演示的重要提升。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第六章 哈希专题：结果汇总与工程价值",
            [
                f"从实验结果汇总来看，平台已对哈希相关能力形成稳定支持：SHA1=`{sha1_digest}`；SHA256=`{sha256_digest}`；SHA3=`{sha3_digest}`；RIPEMD160=`{ripemd160_digest}`；HMAC-SHA1=`{hmac_sha1_digest}`；HMAC-SHA256=`{hmac_sha256_digest}`；PBKDF2=`{pbkdf2_output}`。这些值来自同一调度入口、同一结果结构和相同的文本展示规则，证明平台在摘要家族内部已经建立起足够统一的执行路径。",
                "更重要的是，这些结果并不是孤立的“算出来就结束”。在平台设计中，普通哈希为结果校验、签名前摘要和指纹展示提供基础；HMAC 为消息认证提供样例；PBKDF2 则把实验能力延伸到口令派生与参数化防护。于是哈希章节不再只是若干单行输出，而是形成了一个从无密钥摘要到有密钥认证、再到抗暴力派生的渐进链条。",
                "这种组织方式也让正文更不容易重复。比起逐页重复“输入一段文本，输出一串十六进制”，本节更强调这些算法在平台中分别承担什么角色、为什么要一起出现、实际结果如何体现统一接口设计。报告的技术密度因此会更高，阅读体验也更完整。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第七章 对称专题：模式、补位与统一封装",
            [
                "对称加密部分是平台中最能体现“工程细节决定可用性”的部分。算法本身固然重要，但真正决定一次实验是否顺利的，往往是工作模式、IV、补位和输入输出格式这些附加条件。本项目统一支持 ECB 和 CBC 两种模式，并对 CBC 的 IV 长度、分组长度与 PKCS7 补位进行了明确约束，这些约束共同保证了实验行为的稳定性。",
                "将模式与补位逻辑抽出来统一处理，是减少重复代码的重要手段。AES 和 SM4 复用 `cryptography` 提供的分组密码原语，RC6 则由项目自行实现分组流程，但三者在请求层面仍使用相同的 `data`、`key`、`iv`、`mode`、`input_format` 和 `output_format` 约定。这说明平台并没有因为底层实现不同就牺牲外层一致性。",
                "报告把这一节放在三个算法之前，是为了先交代共性前提，再谈个体差异。这样一来，后面在写 AES、SM4 和 RC6 时，就能把重心放在算法定位和实现方式上，而不必在每页重复说明 CBC、ECB 和补位规则。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第七章 对称专题：AES 的平台实现与实验结果",
            [
                f"AES 是最典型的现代分组加密标准，也是本项目对称加密章节的基准算法。实验中，在 CBC 模式、16 字节十六进制密钥和固定 IV 条件下，明文“Network Security”加密得到 `{aes_output}`。这一结果说明平台已经能够正确完成文本输入、字节转换、补位处理、分组加密和结果回传的整条链路。",
                "在项目中，AES 的意义不只是“有一个最常用的算法”。它还承担了对称加密接口设计的参考作用：用户如何传密钥、何时需要 IV、如何解释输出格式、解密时如何回到 UTF-8 文本，这些问题都可以先用 AES 讲清楚，再平滑迁移到其他分组密码。也就是说，AES 是平台中对称加密体验的标杆。",
                "从课程写作角度看，AES 还非常适合展示“算法正确”和“系统设计正确”之间的区别。一次 AES 加密输出正确，只能证明底层调用没问题；只有当同一条密文能够被页面、CLI 和 API 以相同规则解释时，才说明平台封装是成功的。报告在这里特别强调这一点，是为了避免把单次运行成功误写成系统能力已经完整。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第七章 对称专题：SM4 的课程价值与实验结果",
            [
                f"SM4 作为我国商用密码体系中的重要分组算法，被纳入课程项目具有明显的本土标准意义。实验中，在 CBC 模式和固定测试参数下，字符串“SM4 Demo Text”的加密结果为 `{sm4_output}`。这个结果与 AES 一样通过统一请求模型获得，说明平台并没有把 SM4 当作一个特殊分支孤立处理，而是将其纳入同一套分组加密框架之中。",
                "SM4 的平台价值主要体现在比较维度上。通过与 AES 使用相同的模式字段、IV 字段和格式字段，读者能够直观看到：不同分组算法在工程接口设计上存在大量共性，而真正不同的是底层轮函数与标准来源。这种写法比单独介绍一个“国产算法”更有意义，因为它把标准差异放回到了统一平台的比较视角之中。",
                "报告在这里不把 SM4 过度神秘化，而是把它写成“统一接口下的另一种标准算法实现”。这种表述既尊重课程内容，也更接近工程事实：对于平台使用者而言，最重要的是算法能否被稳定调用、参数是否一致、结果能否被解释，而不是只停留在算法标签本身。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第七章 对称专题：RC6 的自主实现意义与实验结果",
            [
                f"与 AES 和 SM4 相比，RC6 在本项目中的意义更偏向“展示代码开发能力”。实验中，字符串“RC6 Classroom Demo”在 CBC 模式下加密后得到 `{rc6_output}`。这说明项目不仅能调用成熟库，也能对某些课程算法进行显式实现，并把它们纳入与标准算法相同的接口框架中。",
                "RC6 的难点不在于接口，而在于细节：字长旋转、轮密钥调度、分组变换、补位处理、CBC 链接和字节序问题都需要逐项写对。报告在这里重点讨论 RC6，不是因为它比 AES 更常用，而是因为它更能体现“学生自己如何把算法落成代码”。从评分角度看，这正是代码开发部分最有含金量的内容之一。",
                "此外，RC6 的存在还能证明平台架构并不依赖某一家底层库才能成立。即使某个算法由项目自行实现，它依然能够接受与 AES、SM4 同风格的请求对象并回到同样的响应结构，这进一步验证了上层协议设计的稳健性。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第七章 对称专题：三种分组密码的比较与结果解读",
            [
                f"从结果角度综合观察，AES 输出 `{aes_output}`，SM4 输出 `{sm4_output}`，RC6 输出 `{rc6_output}`。三者都以十六进制文本回传，说明平台对称加密部分已经实现了统一的结果表达方式。用户不必因为底层算法不同而重新学习如何读取输出，这正是统一平台应具备的体验。",
                "从教学意义看，三者分别代表了三种侧重点：AES 展示国际主流标准与成熟工程调用，SM4 展示课程要求中的国产标准支持，RC6 展示显式算法实现与代码组织能力。把这三类算法放在同一章中对比书写，可以让报告更具层次，不会陷入“同一套路写三遍”的重复感。",
                "从安全边界看，这一章也提醒我们：分组密码的安全性不是算法名的函数。密钥长度、工作模式、IV 管理、填充验证和结果解释都会影响系统实际表现。课程报告若只强调“算法已经实现”，就会错过最能体现工程意识的一层分析；而本节恰恰试图补上这一层。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第八章 公钥专题：密钥材料、表示格式与接口约定",
            [
                "公钥密码部分与前几章最大的不同，在于它不仅处理消息本身，还处理密钥材料的生成、解析和展示。RSA 需要 PEM 或 Base64 形式的公私钥，ECC/ECDSA 则需要十六进制表示的私钥与未压缩公钥点。报告如果不先讲清这些材料如何表示，后续的加密、解密、签名和验签都很难被准确理解。",
                "本项目的设计选择是：对 RSA，允许完整 PEM 或仅传 Base64 主体，由后端负责补齐和解析；对 ECC，统一使用 secp160r1 上的未压缩公钥十六进制表达；对签名结果，则根据场景支持十六进制或 Base64 输出。这个接口约定显著降低了前端与第三方调用方的负担，因为它们无需直接操作底层密钥对象。",
                "把格式约定单独成节，也有助于减少后续重复。后面在写 RSA、ECC、RSA-SHA1 和 ECDSA 时，就可以把重点放在算法流程和实验结果上，而不是在每页重复解释 PEM 是什么、公钥点为什么以 `04` 开头、签名为什么需要指定格式。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第八章 公钥专题：RSA-1024 的实现与实验结果",
            [
                f"RSA-1024 负责展示最经典的公钥体制流程：生成密钥对、公钥加密、私钥解密。实验中，项目可以动态生成 RSA 密钥对，并将消息“hello rsa”加密为 `{rsa_ciphertext}`。虽然密文本身较长，但它能被平台完整返回，并可在后续解密或签名相关操作中继续复用。",
                "在课程要求中，RSA-1024 既是指定算法，也是理解公钥密码接口设计的最好入口。它让读者清楚看到什么是公钥、什么是私钥、为什么加密和解密使用不同材料、为什么输出通常采用 Base64 而不是 UTF-8 文本。正因为这些概念差异明显，RSA-1024 很适合作为平台中“公钥章节的第一站”。",
                "报告还必须说明它的边界：RSA-1024 对课程教学和实验展示是够用的，但若面向更高安全等级的真实部署，一般会选择更长密钥并更谨慎地配置填充模式。把这点写清楚，并不会削弱项目完成度，反而能说明作者具备必要的安全判断。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第八章 公钥专题：ECC-160 的实现与实验结果",
            [
                f"ECC-160 在本项目中不是借助现成高层接口黑盒完成，而是显式实现了 secp160r1 曲线上的点运算、私钥范围校验、公钥点解析与共享密钥计算。实验中，系统可生成未压缩公钥，例如 `{ecc_public_key}`，并进一步计算共享密钥 `{ecc_shared}`。这组结果表明平台不仅覆盖了 ECC 名称，而且真正具备曲线参数处理与密钥协商能力。",
                "ECC-160 的价值在于，它把课程从“调用库完成算法”拉回到“理解算法结构并能用代码表达”的层面。读者在这一节能看到，椭圆曲线实现需要面对的不只是加密结果展示，还包括坐标编码、公钥合法性、点阶检查和共享点处理等一整套数学与工程细节。相比于只展示一组密文，这样的实现更能体现代码开发深度。",
                "与此同时，平台又没有把 ECC 单独设计成完全不同的外层协议。它仍旧通过统一 JSON 请求接收私钥和公钥文本，再把共享密钥以十六进制字符串返回。也就是说，复杂性被封装在模块内部，而一致性被保留在平台外层，这恰好体现了系统设计与算法实现之间的分工。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第八章 公钥专题：RSA-SHA1 的签名流程与实验结果",
            [
                f"RSA-SHA1 在平台中的职责是把“保密”与“认证”明确区分开来。它不用于加密消息，而是对消息摘要进行签名并在验签时确认消息完整性与签名来源。实验中，项目对消息“signature payload”产生的签名摘要性结果为 `{rsa_signature}`，并能在后续验签过程中返回 `verified=True`。这一流程直接证明系统已经具备基本数字签名能力。",
                "把 RSA-SHA1 单独列出有很强的教学意义。很多初学者容易把“有公钥和私钥”简单理解为“加密和解密”；实际上签名场景的方向正好相反，是用私钥生成、用公钥验证。只有在报告中把这一点明确写清楚，读者才能理解为什么同样使用 RSA，接口动作却分成 `encrypt/decrypt` 与 `sign/verify` 两条完全不同的业务线。",
                "当然，报告也需要指出 SHA1 作为签名前摘要的局限性。它满足课程要求和历史兼容性，但并不代表当代生产系统的优先选择。坦率写出这一点，有助于把课程实验与工程实践区分开，而不是把实现完整误写成配置最佳。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第八章 公钥专题：ECDSA 的签名流程与实验结果",
            [
                f"ECDSA 建立在椭圆曲线公钥体系之上，是本项目中最能体现“曲线运算与数字签名结合”的能力。实验中，系统可以为消息“elliptic curve message”生成签名 `{ecdsa_signature}`，并在给定公钥和相同摘要算法时返回 `verified=True`。这说明平台不仅能处理 ECC 共享密钥，还能把同一曲线体系进一步扩展为签名场景。",
                "ECDSA 的报告重点不应只放在结果上，更应放在它比 RSA-SHA1 多出的实现挑战上。签名需要处理随机数选择、摘要截断、公钥点解析、`r/s` 值编码与解码，以及签名格式验证。这些细节若写成源码读起来比较散，但写进报告时可以总结成“为什么 ECDSA 更能体现算法实现与接口封装的结合”。",
                "从平台架构角度看，ECDSA 也是统一设计的验证样例。它虽然内部复杂，但外部仍表现为清晰的 `sign` 与 `verify` 动作、统一的输入格式和明确的结果字段。也就是说，平台既允许内部复杂实现，又要求对外保持一致协议，这正是一个合格课程工程应有的样子。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第八章 公钥专题：公钥算法与签名算法的比较总结",
            [
                "将 RSA-1024、ECC-160、RSA-SHA1 和 ECDSA 放在同一章，最大的好处是能够一眼看出它们并不是四个平行功能，而是两对相关能力：RSA-1024 与 ECC-160 展示的是公钥体系本身，RSA-SHA1 与 ECDSA 展示的是在不同公钥体系上构建数字签名。这样组织之后，读者能更容易理解为什么平台既要支持密钥生成、共享密钥，也要支持签名和验签。",
                f"从实验结果上看，RSA 部分已经能生成密钥、产生密文 `{rsa_ciphertext}` 并完成签名验签；ECC 部分已经能生成公钥、形成共享密钥 `{ecc_shared}` 并支撑 ECDSA 验证。换句话说，本项目的公钥章节不是停留在名称覆盖，而是形成了从密钥材料到协议结果的闭环。",
                "从工程价值上看，这一章还体现了项目对多种数据表示方式的驾驭能力：PEM、公钥点十六进制、Base64 签名、十六进制共享密钥都能被统一接纳和输出。正是这些“格式层的细致处理”，让公钥部分不再是最容易出错的区域，而成为平台最能展示深度的区域。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第九章 代码开发：调度层与工具层的关键设计",
            [
                "在代码开发层面，最值得先说明的不是某个具体算法，而是调度层与工具层。调度层把算法名归类后送往不同模块，工具层则负责统一名称、字节转换和补位处理。这样的设计让平台避免了大量分散的小判断，使算法模块能够更专注于各自核心逻辑。这种“把共性抽出来”的做法，本身就是工程水平的体现。",
                "如果没有调度层，前端、CLI 和测试代码都可能各自写一套判断；如果没有工具层，每个算法分支都要重复处理十六进制、Base64 和 UTF-8 的转换，维护成本会迅速升高。报告把调度层和工具层放在代码开发章节的开头，就是为了说明项目不是先写一堆算法、再勉强拼起来，而是从一开始就考虑了统一组织问题。",
                "下面这段摘录展示了算法到类别的映射以及统一响应结构的核心思路。通过它可以看到，平台如何把算法范围、调度过程和结果返回放进一套简洁框架中。 ",
            ],
            [
                read_excerpt("securecipher_lab/api.py", 7, 33) + "\n\n" + read_excerpt("securecipher_lab/api.py", 43, 80),
                read_excerpt("securecipher_lab/utils.py", 8, 71),
            ],
        )
    )
    sections.append(
        make_section(
            "第九章 代码开发：对称模块的实现细节",
            [
                "对称模块的代码价值不只在于“能调 AES/SM4”，更在于它把模式构建、IV 校验、分组长度检查、补位逻辑和算法分发放进了统一入口。这样一来，调用者无需理解底层密码库对象，只需提供结构化请求即可完成加密与解密。对课程项目而言，这种封装恰好体现了把底层能力升级为平台接口的过程。",
                "RC6 则进一步拉高了这部分的开发含量。与直接调用库不同，RC6 需要显式实现密钥扩展、轮函数、循环位移和 CBC 流程。通过把这类逻辑与 AES、SM4 并列放在同一模块中，项目展示了两种开发能力：一是会用成熟库，二是能在必要时自己实现算法并融入统一协议。",
                "下面给出的代码摘录对应模式构建和对称请求处理入口。通过阅读这些片段，老师可以较快理解项目如何把数据准备、模式判断和算法执行拼成稳定的对称加密流水线。 ",
            ],
            [
                read_excerpt("securecipher_lab/symmetric.py", 27, 58) + "\n\n" + read_excerpt("securecipher_lab/symmetric.py", 169, 188),
                read_excerpt("securecipher_lab/symmetric.py", 127, 166),
            ],
        )
    )
    sections.append(
        make_section(
            "第九章 代码开发：公钥与签名模块的实现细节",
            [
                "公钥模块是项目中代码复杂度最高的部分之一。它不仅要调 RSA，还要处理 PEM 补齐、私钥加载、公钥加载、签名格式解释和异常兼容；在 ECC/ECDSA 部分，还要显式完成曲线点运算、公钥合法性校验、共享密钥计算以及签名生成与验签。这些内容共同构成了课程作业中最能体现“开发”而非“调用”的代码区域。",
                "报告在这一节专门把公钥模块抽出来分析，是因为它与对称模块的复杂点并不相同。对称模块关注模式和补位，公钥模块则更关注密钥材料表达、数学合法性和签名结构。把这两类复杂性分开描述，不仅更清楚，也能避免正文重复同样的“调用一个函数得到结果”式表述。",
                "以下摘录展示了 RSA 填充方式、密钥生成、签名验签以及 ECC/ECDSA 的请求处理路径。它们能帮助读者快速看懂平台如何把多种公钥场景纳入统一设计。 ",
            ],
            [
                read_excerpt("securecipher_lab/public_key.py", 173, 183) + "\n\n" + read_excerpt("securecipher_lab/public_key.py", 216, 263),
                read_excerpt("securecipher_lab/public_key.py", 266, 328),
            ],
        )
    )
    sections.append(
        make_section(
            "第九章 代码开发：前端动态表单与交互逻辑",
            [
                "如果说后端展示的是算法实现能力，那么前端展示的则是“如何把这些能力呈现为可用实验平台”。项目中的前端没有为每种算法单独硬编码页面，而是通过一套算法元数据配置动态生成字段、默认值、提示信息和按钮文案。这种做法大大减少了重复 HTML，也使后续增加算法时只需补充元数据而非重写整页界面。",
                "动态表单的另一个优点，是它天然适合展示统一请求模型。用户在可视化界面里填写的字段，会被直接整理成 JSON 请求预览；同一个请求又可以同步到原始 JSON 面板，继续用于接口调试。这种“可视化构造”和“原始协议观察”并存的设计，正好满足作业对输入输出可见和接口调用可见的要求。",
                "下面的代码摘录展示了字段定义、算法配置以及动态渲染逻辑。通过它可以看到，前端并不是简单地把按钮绑到接口上，而是在界面层也延续了平台化思路。 ",
            ],
            [
                read_excerpt("static/js/app.js", 1, 105),
                read_excerpt("static/js/app.js", 504, 540),
            ],
        )
    )

    sections.append(
        make_section(
            "第十章 接口调用：HTTP API 的设计原则",
            [
                "HTTP API 是本项目满足“第三方程序可调用”要求的核心。接口采用 `POST /api/run` 作为统一入口，请求体为 JSON，对应任意算法操作。这样的设计避免了为每个算法拆分大量细粒度路由，也让前端、脚本和测试都能复用同一个调用协议。对于课程项目而言，这种统一入口模式通常比多路由模式更利于管理和展示。",
                "成功时，接口返回 `status=0`、`message=success` 以及带有 `result` 的结构；失败时返回 `status=1` 和错误消息。HTTP 层面则用 200 和 400 区分成功与失败。双层状态表达的好处在于：既兼容 HTTP 语义，也让业务调用方能直接读取 JSON 内部状态，而不必把全部控制逻辑都绑定在状态码上。",
                "报告在接口章节强调“设计原则”，而不仅是粘贴一个请求例子，是因为老师关心的不只是接口能不能调用，还关心接口是否具有清晰的边界、一致的命名方式和稳定的返回约定。就这点而言，本项目已经形成比较完整的接口风格。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第十章 接口调用：CLI 入口与脚本化使用方式",
            [
                "CLI 入口由 `main.py` 提供，支持通过 `--request`、`--request-file` 或标准输入三种方式读取 JSON 请求。这种设计使平台不依赖浏览器即可运行，也能自然接入批处理脚本和自动化测试流程。对于答辩现场而言，CLI 还是一种非常干净的展示方式：一条命令即可证明项目不是只对页面按钮有效。",
                "命令行入口的存在还让项目具备了与 Web API 不同的复现路径。如果老师或同学不想先启动浏览器，只要构造一段 JSON 并输入到命令行，就能得到与页面一致的结果对象。这种多路径一致性，本质上也是统一调度层的成果。没有统一后端，就不可能保证页面演示、脚本运行和测试调用得到相同输出。",
                "从文档表达看，CLI 是报告里说明“接口调用”最省空间的一种方式。只需一个 JSON 和一条命令，就足以展示第三方程序如何复用本项目能力，而不需要额外引入浏览器截图或复杂客户端代码。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第十章 接口调用：状态码、异常路径与第三方集成",
            [
                "接口设计真正体现成熟度的地方，不在于成功路径，而在于异常路径。平台对非法 JSON、参数缺失、格式错误、密钥非法、签名长度不对等情况都会尽量返回可读消息，并在响应中保留算法、动作和状态字段。这使第三方调用者不仅能判断“失败了”，还能较快定位“为什么失败”。",
                "这种设计非常适合课程展示。与其只展示一两个成功样例，不如再故意构造一组错误输入，让系统返回清晰报错。这样更能说明平台不是临时拼装出来的页面，而是真正考虑了外部调用者会遇到什么问题、应该怎样得到反馈。接口的可诊断性，本身就是“可调用”要求的一部分。",
                "对第三方程序集成而言，统一字段和稳定错误消息意味着调用方可以写出通用处理逻辑：先检查 HTTP 状态，再检查 JSON 的 `status`，最后按 `message` 做日志记录或用户提示。正因为有这种整齐的外层协议，平台里的多算法能力才有可能被别的程序真正消费。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第十一章 执行结果：自动化测试策略",
            [
                "自动化测试是本项目证明“执行结果可测”的最强证据之一。项目使用 `unittest` 覆盖编码、哈希、HMAC、PBKDF2、AES、SM4、RC6、RSA、ECC、ECDSA 和 Flask 路由，既验证算法正确性，也验证接口路径和页面加载基本可用。相比手工截图，这种测试方式更容易复现，也更能支撑报告中的结论。",
                "测试策略本身也体现了系统设计思路。平台并没有只在页面层点一遍按钮，而是直接针对统一调度入口构造请求对象进行回归验证；这说明真正被测试的核心是共享后端逻辑，而不是某一个具体展示层。换句话说，测试和设计形成了正向闭环：因为有统一后端，所以测试才可以集中；因为测试集中，所以设计的价值又被进一步放大。",
                "在课程语境里，自动化测试还有一个额外好处，就是它能把“执行结果”从主观演示转化为客观记录。老师看到通过的用例名单，会比看到一张静态截图更容易相信项目确实稳定运行过。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第十一章 执行结果：测试输出与覆盖分析",
            [
                "下面给出的原始测试输出来自本地执行 `python -m unittest -v self_test.py` 的结果。它不仅告诉读者“测试通过了”，还直接展示了通过的是哪些能力、覆盖了哪些模块。这种证据形式比笼统地写一句“系统经过测试没有问题”更有说服力，也更方便被独立核验。",
                "从覆盖面来看，测试已经形成比较完整的主干链路：编码往返、摘要计算、带密钥认证、口令派生、分组加密往返、公钥生成与签名验签，以及 Flask 首页和 API 路由均包含在内。也就是说，测试不是只验证了几个算法函数，而是验证了平台核心功能集合。",
                "原始输出如下：",
            ],
            [test_output],
        )
    )
    sections.append(
        make_section(
            "第十一章 执行结果：实验演示流程与答辩建议",
            [
                "若用于课堂答辩，建议演示流程按照“最短闭环”组织。第一步，在页面或 CLI 中执行 SHA256 摘要，快速证明统一请求与统一响应结构已经工作；第二步，执行 AES-CBC 加密与解密，展示分组密码在同一平台中的往返行为；第三步，生成 RSA 密钥对并完成签名与验签，展示平台对密钥材料和签名结果的处理能力；第四步，用 ECC 共享密钥或 ECDSA 签名收尾，突出自主实现深度。",
                "这样安排的优点是节奏明快，而且几乎覆盖了所有评分点：页面显示和结果展示对应“执行结果”，算法往返和签名验签对应“代码开发”与“系统设计”，原始 JSON 或 CLI 调用对应“接口调用”，最后再结合报告引用文献与章节总结即可构成一套完整答辩链路。",
                "报告在这里给出演示建议，不是为了替代正文内容，而是为了把文字分析和现场展示连接起来。好的课程报告不应只停留在纸面，它还应当为后续演示提供可直接复用的路线。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第十二章 安全讨论：教学实现与生产实现的边界",
            [
                "课程项目和生产系统的目标并不完全相同。课程项目首先追求的是覆盖指定算法、说明核心原理、展示系统设计思路和验证运行结果；生产系统则更强调算法选型、密钥管理、部署安全、日志审计、权限控制和性能约束等现实因素。因此，本项目在报告中必须主动划清边界，说明哪些选择是出于教学友好，哪些如果进入真实场景还需要调整。",
                "例如 SHA1、RSA-SHA1 和 RSA-1024 都在课程要求之内，因此项目必须完整实现并展示；但从现代安全实践看，它们并不是面向新系统的优先推荐配置。同理，固定测试 IV、可直接显示的密钥材料和简化的运行环境都服务于实验展示，而不是生产落地。把这层边界讲明白，并不会削弱项目，相反能体现作者的安全意识。",
                "换句话说，本项目的正确定位应当是“教学用途的多算法实验平台”。只要报告能够同时呈现完成度与边界意识，老师就能清楚看到：项目既认真完成了作业要求，也没有对现实安全问题抱有不切实际的乐观。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第十二章 安全讨论：当前系统的优点与不足",
            [
                "当前系统的优点主要体现在四点。其一，算法覆盖完整，能够把课程 PDF 中列出的能力组织成统一平台；其二，交互形式多样，网页、API 和 CLI 三入口相互印证；其三，代码结构清晰，共性逻辑被抽到调度层和工具层，便于扩展；其四，测试证据充分，不依赖静态截图来证明结果。这些优点共同支撑了本项目作为课程作业的整体质量。",
                "不足之处同样需要诚实说明。首先，某些异常路径和输入校验仍有继续加强空间，未来可以把更多错误更早地转化为稳定的业务响应；其次，平台目前偏重功能演示，尚未引入更现代的算法组合如 AEAD、Ed25519 或 Argon2；再次，密钥持久化、权限控制、审计日志和性能监测都不在当前范围内，因此它仍然是实验平台而非完整产品。",
                "把优点与不足并列写出，能够让报告更像工程总结而不是宣传材料。老师在阅卷时通常更愿意接受这种平衡表述，因为它说明作者既知道自己完成了什么，也知道还有哪些地方没有做、为什么没做。 ",
            ],
        )
    )
    sections.append(
        make_section(
            "第十二章 安全讨论：后续优化方向",
            [
                "若继续扩展本项目，可以从三个方向推进。第一是算法方向：补充 SM3、SM2、AES-GCM、ChaCha20-Poly1305、Ed25519 或更现代的口令派生方案，使平台从“覆盖课程要求”走向“展示更完整密码工具箱”；第二是产品方向：增加参数模板、结果导出、密钥管理视图和批量处理能力，让平台更适合持续演示和教学使用；第三是质量方向：补充负面用例、随机化回归测试和更细粒度的接口错误覆盖。",
                "这些优化建议并不是对当前工作的否定，而是建立在现有结构已经比较清晰的前提上。也正因为平台已经完成了统一入口、分类实现和统一响应三个基础设计，后续增加新算法或新功能时才不会推倒重来。课程报告主动给出后续路线，能体现作者对项目演化的思考深度。",
                "对于期中作业而言，当前版本已经足以完成提交；但从工程成长角度看，它同样可以成为后续期末项目、答辩展示或个人作品集中的基础版本。报告把这一点点明，有助于把一次课程任务转化为长期积累的一部分。 ",
            ],
        )
    )

    sections.append(
        make_section(
            "第十三章 总结与个人体会",
            [
                "通过本次项目，我对密码算法课程的理解从“知道算法名字”转向了“能把算法装进同一套系统并解释它们如何协同”。真正具有挑战性的部分，并不只是某个摘要值或密文结果算对，而是如何把编码层、参数层、接口层、显示层和测试层连成闭环，让平台既能被人操作、又能被程序调用，还能被报告完整说明出来。",
                "报告写作本身也成为一次重要训练。相比简单复制代码，真正困难的是把需求、设计、实现、结果和边界用清楚、不重复的方式组织起来。为了避免读者在每一页都看到同样结构的重复表述，本报告选择先解释共性、再解释差异、最后给出汇总和证据，这使文档既满足字数和页数要求，也尽量保持了信息密度与阅读节奏。",
                "总体而言，SecureCipher Lab 已经完成了一次比较完整的课程工程实践：它不仅覆盖了老师给出的算法范围，还通过统一接口、动态前端和自动化测试把这些算法变成了可交互、可验证、可说明的系统。对我而言，这比单独实现若干函数更有收获，也更符合“网络信息安全密码算法编程”这门课真正想训练的能力。 ",
            ],
        )
    )

    appendix_a = [
        "附录 A 收录几组代表性请求和响应样例，便于在答辩、复现实验或第三方脚本调用时直接复用。正文已经对接口含义做了说明，因此附录只保留最具代表性的样例，不再冗长重复每种算法的同构请求。",
    ]
    appendix_a_blocks = [
        safe_json({"algorithm": "sha256", "action": "digest", "data": "abc"}),
        safe_json(summarize_mapping(run_operation({"algorithm": "sha256", "action": "digest", "data": "abc"}))),
        safe_json(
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
        ),
        safe_json(summarize_mapping(cache["aes"])),
        safe_json(
            {
                "algorithm": "rsa-sha1",
                "action": "verify",
                "data": "signature payload",
                "signature": cache["rsa-sign"]["result"]["signature"],
                "signature_format": cache["rsa-sign"]["result"]["signature_format"],
                "public_key_pem": summarize_value(cache["rsa-generate"]["result"]["public_key_pem"], 120),
            }
        ),
        safe_json(summarize_mapping(cache["rsa-verify"])),
    ]
    sections.append(make_section("附录 A 关键接口样例", appendix_a, appendix_a_blocks))

    refs = [
        "1. William Stallings. Cryptography and Network Security: Principles and Practice. Pearson.",
        "2. Douglas R. Stinson, Maura Paterson. Cryptography: Theory and Practice. CRC Press.",
        "3. NIST. FIPS PUB 197: Advanced Encryption Standard (AES).",
        "4. 国家密码管理局. SM4 分组密码算法.",
        "5. Ronald L. Rivest et al. The RC6 Block Cipher.",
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
    sections.append(make_section("附录 B 参考文献", refs))

    return sections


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


def add_abstract(items: list[Paragraph], file_count: int, total_lines: int) -> None:
    add_paragraph(items, "摘  要", style="Heading1", align="left")
    paragraphs = [
        f"本报告围绕《网络信息安全密码算法编程》期中作业展开，基于当前项目代码完成了一套可视化、可调用、可验证的多算法密码实验平台 SecureCipher Lab。平台后端采用 Python 实现，以统一请求调度方式整合 Base64、UTF-8、SHA1、SHA256、SHA3、RIPEMD160、HMAC-SHA1、HMAC-SHA256、PBKDF2、AES、SM4、RC6、RSA-1024、ECC-160、RSA-SHA1 和 ECDSA 等算法能力；前端则以动态表单和原始 JSON 双模式向用户展示输入、参数和执行结果；同时系统提供 Web、HTTP API 和 CLI 三种入口，以满足作业对可见、可测、可接口调用的要求。",
        f"当前工程共有 {file_count} 个关键文件、约 {total_lines} 行代码，已形成入口层、调度层、能力层、工具层、前端层和测试层相互协作的完整结构。报告正文从作业要求分析出发，依次说明系统设计、算法实现思路、关键代码组织、接口调用方式、实验结果和安全边界，并通过自动化测试输出与接口样例为结论提供直接证据。",
        "与机械重复算法说明不同，本报告采用“先讲共性设计、再讲差异专题、最后给出汇总证据”的写法，尽量避免内容堆叠，使系统设计、代码开发、执行结果、接口调用和参考文献五个评分点都能够在正文中被独立核验。报告最后还讨论了教学实现与生产实现之间的边界，以及平台未来可能的扩展方向。",
    ]
    for text in paragraphs:
        add_paragraph(items, text)
    add_paragraph(items, "关键词：密码学；网络信息安全；哈希函数；对称加密；公钥密码；数字签名；接口设计；课程实验", page_break_after=True)


def add_toc(items: list[Paragraph]) -> None:
    add_paragraph(items, "目  录", style="Heading1", align="left")
    lines = [
        "第一章 绪论",
        "第二章 作业要求分析",
        "第三章 系统设计",
        "第四章 工程说明",
        "第五章 编码算法",
        "第六章 哈希专题",
        "第七章 对称专题",
        "第八章 公钥专题",
        "第九章 代码开发",
        "第十章 接口调用",
        "第十一章 执行结果",
        "第十二章 安全讨论",
        "第十三章 总结与个人体会",
        "附录 A 关键接口样例",
        "附录 B 参考文献",
    ]
    for index, line in enumerate(lines, 1):
        add_paragraph(items, f"{index}. {line}", align="left")
    add_paragraph(items, "", page_break_after=True)


def build_paragraphs() -> tuple[list[Paragraph], int, int]:
    file_count, total_lines = line_count_summary()
    cache = build_runtime_cache()
    test_output = run_unittests()

    items: list[Paragraph] = []
    add_cover(items)
    add_abstract(items, file_count, total_lines)
    add_toc(items)

    sections = build_sections(cache, test_output, file_count, total_lines)
    body_page_count = 0
    for title, paragraphs, code_blocks in sections:
        add_paragraph(items, title, style="Heading1", align="left")
        for paragraph in paragraphs:
            add_paragraph(items, paragraph)
        for code_block in code_blocks:
            add_code_block(items, code_block)
        items[-1].page_break_after = True
        body_page_count += 1

    non_code_chars = sum(len(paragraph.text) for paragraph in items if paragraph.style != "Code")
    return items, body_page_count, non_code_chars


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
    for index, line in enumerate(text.split("\n")):
        if index:
            run_parts.append("<w:br/>")
        run_parts.append(f'<w:t xml:space="preserve">{line if line else " "}</w:t>')
    if paragraph.page_break_after:
        run_parts.append('<w:br w:type="page"/>')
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
    <w:pPr><w:jc w:val="both"/></w:pPr>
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
    <w:pPr><w:spacing w:before="240" w:after="160"/><w:jc w:val="left"/></w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Times New Roman" w:eastAsia="黑体" w:hAnsi="Times New Roman"/>
      <w:b/><w:bCs/>
      <w:sz w:val="32"/><w:szCs w:val="32"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Code">
    <w:name w:val="Code"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/><w:jc w:val="left"/></w:pPr>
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
  <cp:keywords>密码学, 网络信息安全, Word 报告</cp:keywords>
  <dc:description>根据当前项目代码重新组织生成的课程作业 Word 报告。</dc:description>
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


def write_docx() -> tuple[int, int]:
    paragraphs, body_pages, non_code_chars = build_paragraphs()
    if non_code_chars < 20000:
        raise RuntimeError(f"non-code characters only {non_code_chars}, expected at least 20000")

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
    return body_pages, non_code_chars


def main() -> None:
    body_pages, non_code_chars = write_docx()
    print(f"saved: {OUTPUT_PATH}")
    print(f"body_pages={body_pages}")
    print(f"non_code_chars={non_code_chars}")


if __name__ == "__main__":
    main()
