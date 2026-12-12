EMS-PDP 五组实验代码
================================

一、虚拟机与并行设置
--------------------
虚拟机配置：4 个处理器 × 每处理器 2 个内核 = 8 个虚拟 CPU 核心。
每个工作进程单独初始化 Charm-Crypto 的 PairingGroup("SS512")；
主进程只传递序列化群元素和普通 Python 数据，不跨进程共享 PairingGroup 对象。



注意：进程池会启动 8 个工作进程，但某一阶段实际能否让 8 个核心同时繁忙，
取决于该阶段是否存在至少 8 个相互独立的任务。比如陷门查询只有 2 个关键字时，
最多只有 2 个关键字级任务可并行，不能为了显示 100% CPU 而重复计算并污染实验数据。
证明验证中最后的少量配对运算也存在天然串行/任务数限制。

二、文件列表
------------
bench_common.py
    公共密码学操作、SS512 上下文序列化。

exp1_tag_generation.py
    实验1：Tag Generation。

exp2_index_generation.py
    实验2：Index Generation。

exp3_trapdoor_generation.py
    实验3：Trapdoor Generation。

exp4_search.py
    实验4：Search。

exp5_proof_generation_verification.py
    实验5：Proof Generation + Verification。

三、实验参数
------------
操作系统：Ubuntu 18.04
Python：Python 3
密码学库：Charm-Crypto
双线性群：SS512
群元素序列化大小（按论文配置）：ZR=30 bytes，G1=90 bytes，GT=174 bytes

实验变量按 EMS-PDP 第7.2节设置：
1. TagGen：每文件50个数据块、10个关键字，文件数50到500。
2. IndexGen：文件数N=10,000，每文件关键字数2到20。
3. TrapdoorGen：N=1，查询关键字数2到20。
4. Search：查询关键字数固定为10，匹配文件数50到250。
5. ProofGen/Verify：每文件1,000个数据块，匹配文件数50到250。

四、运行方式
------------
将本目录下六个文件放在同一目录，在 Ubuntu 环境中执行：

    python3 exp1_tag_generation.py
    python3 exp2_index_generation.py
    python3 exp3_trapdoor_generation.py
    python3 exp4_search.py
    python3 exp5_proof_generation_verification.py


五、性能计时口径
----------------
进程池在各实验计时前创建，进程启动和 SS512 上下文初始化不计入单次算法耗时；
任务分发、进程间数据传递及结果汇总发生在计时区间内。

六、复现边界（请务必阅读）
--------------------------
1. EMS-PDP
   bench_common.py 中 EMS-PDP 核心群运算按此前整理的论文公式实现；MSP 使用
   K-of-K AND 查询的 Vandermonde 表示作为统一测试策略。

2. EDI-K
   EDI-K 的关键字陷门/索引/搜索按逐关键字工作负载建模；证明生成和验证采用
   论文中的响应证据结构。EDI-K 原文没有定义与 EMS-PDP 完全同接口的独立预上传
   TagGen，因此实验1中的 EDI-K-proxy 是响应证据生成代理，不应直接表述为原文
   精确 TagGen。

3. OneProof
   OneProof 原文使用复合阶双线性群；本实验为了统一实验环境，采用 SS512 适配实现，
   不是原始复合阶构造的逐字节等价实现。状态关联索引的关键字链按关键字拆分并行，
   每条链内部仍保持前后状态依赖；跨进程边界显式传递前一段末状态。

4. Challenge size
   第三篇论文第7.2节没有给出 PDP 挑战块数 c 的明确数值。本代码暂设为20。

5. AES-256
   当前代码未将文件 AES 加密和状态指针 AES 加解密纳入计时，主要测量协议中的
   配对群、哈希、指数运算及索引/证明计算。

6. 测量建议
   IndexGen 的 N=10,000 规模较大，默认只测1次；正式实验建议在资源允许时重复至少
   3至5次，报告 mean±std。所有对比应在同一虚拟机、同一 Charm-Crypto/PBC 版本下运行。

七、依赖
--------
Charm-Crypto（需按 Ubuntu 18.04 环境正确安装并确认 SS512 可用）。
其他依赖均为 Python 标准库。

先做小规模试运行，确认进程池可以启动8个进程、每个子进程可初始化 SS512，
再运行完整实验。若子进程报错，请保留完整 Traceback，特别是 worker 子进程中的
第一条异常信息。
