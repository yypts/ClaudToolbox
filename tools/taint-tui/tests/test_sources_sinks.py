from __future__ import annotations

import pytest

from tests.conftest import SAMPLES


def _source(result, function_id=None, kind=None):
    sources = result.sources
    if function_id:
        sources = [s for s in sources if s.function == function_id]
    if kind:
        sources = [s for s in sources if s.kind == kind]
    return sources


def _paths(result, sink_kind=None, source_kind=None):
    out = []
    for p in result.paths:
        sink = result.sink_by_id(p.sink)
        src = result.source_by_id(p.source)
        if sink_kind and (sink is None or sink.kind != sink_kind):
            continue
        if source_kind and (src is None or src.kind != source_kind):
            continue
        out.append(p)
    return out


def test_read_source_and_ret_overwrite(analyze_sample):
    loaded, disasm, funcs, result = analyze_sample("read_ret")
    main = next(f for f in funcs if f.name == "main")
    reads = [s for s in _source(result, main.id) if s.kind == "stdin_read"]
    assert len(reads) == 1
    src = reads[0]
    assert src.call_expr == "read(0, rbp-0x40, 0x100)"
    assert src.target_buffer == "rbp-0x40"
    assert src.buffer_size == 0x100
    assert src.confidence == "high"
    # argv is also an explicitly supported input source.
    assert any(s.kind == "argv" for s in result.sources)
    ret_paths = _paths(result, sink_kind="ret_overwrite", source_kind="stdin_read")
    assert len(ret_paths) == 1
    p = ret_paths[0]
    assert p.offset == 0x48
    assert p.confidence == "high"
    assert p.function_chain == ["main"]
    sink = result.sink_by_id(p.sink)
    assert sink.offset_from_source == 0x48
    assert sink.address > src.address
    assert "返回地址" in sink.tainted_operand
    assert any("不判断可利用性" in lim for lim in p.limitations)


def test_gets_source(analyze_sample):
    loaded, disasm, funcs, result = analyze_sample("gets")
    main = next(f for f in funcs if f.name == "main")
    srcs = [s for s in _source(result, main.id) if s.kind == "gets"]
    assert len(srcs) == 1
    assert srcs[0].target_buffer == "rbp-0x40"
    assert srcs[0].confidence == "high"
    assert "gets(" in srcs[0].call_expr


def test_scanf_source(analyze_sample):
    loaded, disasm, funcs, result = analyze_sample("scanf")
    main = next(f for f in funcs if f.name == "main")
    srcs = [s for s in _source(result, main.id) if s.kind == "scanf"]
    assert len(srcs) == 1
    src = srcs[0]
    assert src.confidence == "medium"
    assert src.target_buffer == "rbp-0x40"
    assert '"%s"' in src.call_expr
    assert "__isoc99_scanf" in src.call_expr or "scanf" in src.call_expr


def test_syscall_read_source(analyze_sample):
    loaded, disasm, funcs, result = analyze_sample("syscall_read")
    main = next(f for f in funcs if f.name == "main")
    srcs = [s for s in _source(result, main.id) if s.kind == "stdin_read"]
    assert len(srcs) == 1
    src = srcs[0]
    assert src.call_expr.startswith("syscall read(")
    assert src.target_buffer == "rbp-0x40"
    assert src.buffer_size == 0x100
    assert src.confidence == "high"
    insns = disasm.decode(loaded.read_vaddr(main.address, main.size), main.address)
    syscall = next(i for i in insns if i.address == src.address)
    assert syscall.is_syscall()
    assert _paths(result, sink_kind="ret_overwrite")


def test_system_and_format_sinks(analyze_sample):
    _, _, funcs, sys_result = analyze_sample("system_arg")
    system_paths = _paths(sys_result, sink_kind="system_arg", source_kind="stdin_read")
    assert len(system_paths) == 1
    p = system_paths[0]
    assert p.confidence == "high" and p.offset == 0
    assert any(st.mnemonic == "lea" and st.offset_delta == 0 for st in p.steps)
    assert any(st.mnemonic == "mov" and "rdi" in st.location for st in p.steps)
    sink = sys_result.sink_by_id(p.sink)
    assert "rdi" in sink.tainted_operand
    assert any("不生成 exploit" in lim for lim in p.limitations)

    _, _, _, fmt_result = analyze_sample("printf_fmt")
    fmt_paths = _paths(fmt_result, sink_kind="printf_format", source_kind="stdin_read")
    assert len(fmt_paths) == 1
    assert fmt_paths[0].confidence == "high"
    assert fmt_paths[0].offset == 0
    assert "格式串" in fmt_result.sink_by_id(fmt_paths[0].sink).detail

    _, _, _, literal_result = analyze_sample("printf_literal")
    assert not _paths(literal_result, sink_kind="printf_format")


def test_mov_load_from_tainted_slot_reaches_system(analyze_sample):
    _, _, _, result = analyze_sample("system_load")
    paths = _paths(result, sink_kind="system_arg", source_kind="stdin_read")
    assert len(paths) == 1
    assert paths[0].confidence == "high"
    # The load must be annotated as a tainted register transfer.
    assert any(st.mnemonic == "mov" and st.location == "reg:rax" and "stack:rbp" in st.effect for st in paths[0].steps)


def test_indirect_call_register_and_memory(analyze_sample):
    _, _, _, result = analyze_sample("indirect")
    paths = _paths(result, sink_kind="indirect_call")
    assert len(paths) == 1
    assert paths[0].confidence == "low"
    sink = result.sink_by_id(paths[0].sink)
    assert "rax" in sink.tainted_operand
    assert any("进入未解析函数，污染可能扩散" in lim for lim in paths[0].limitations)

    _, _, _, mem_result = analyze_sample("indirect_mem")
    mem_paths = _paths(mem_result, sink_kind="indirect_call")
    assert len(mem_paths) == 1
    assert mem_paths[0].confidence == "low"
    sink = mem_result.sink_by_id(mem_paths[0].sink)
    assert "rbp-0x8" in sink.tainted_operand


def test_unresolved_external_call_is_low_and_stops(analyze_sample):
    _, _, _, result = analyze_sample("unresolved")
    paths = _paths(result, sink_kind="unresolved_call")
    assert len(paths) == 1
    p = paths[0]
    assert p.confidence == "low"
    sink = result.sink_by_id(p.sink)
    assert "strlen" in sink.detail
    assert any("进入未解析函数，污染可能扩散" in lim for lim in p.limitations)
    # No path may continue through strlen into printf.
    assert not _paths(result, sink_kind="printf_format")


def test_write_leak_sink(analyze_sample):
    _, _, _, result = analyze_sample("leak")
    paths = _paths(result, sink_kind="write_arg", source_kind="stdin_read")
    assert len(paths) == 1
    assert paths[0].confidence == "high" and paths[0].offset == 0
    assert "信息泄露" in result.sink_by_id(paths[0].sink).detail


def test_cross_function_propagation(analyze_sample):
    _, _, _, result = analyze_sample("cross_func")
    paths = _paths(result, sink_kind="system_arg")
    helper_paths = [p for p in paths if len(p.function_chain) > 1]
    assert len(helper_paths) == 1
    p = helper_paths[0]
    assert p.function_chain == ["main", "helper"]
    assert p.confidence == "medium"
    assert any("跨函数传播为粗粒度" in lim for lim in p.limitations)
    assert any(st.mnemonic == "call" and "helper" in st.effect for st in p.steps)


def test_return_value_propagation_is_coarse_and_low(analyze_sample):
    _, _, _, result = analyze_sample("ret_taint")
    paths = _paths(result, sink_kind="system_arg")
    assert len(paths) == 1
    p = paths[0]
    assert p.confidence == "low"
    assert p.function_chain == ["main", "echo", "main"]
    assert any("返回值" in lim for lim in p.limitations)
    assert any(st.mnemonic == "ret" for st in p.steps)


def test_conditional_branch_summary_and_confidence(analyze_sample):
    _, _, _, result = analyze_sample("branch")
    paths = _paths(result, sink_kind="system_arg")
    assert len(paths) == 1
    p = paths[0]
    assert p.confidence == "medium"
    assert p.branch_summary
    assert any("jne" in b for b in p.branch_summary)
    assert any("经过条件分支" in lim for lim in p.limitations)
    assert any("未做路径敏感分析" in lim for lim in p.limitations)


def test_heap_source_is_not_silently_tracked(analyze_sample):
    _, _, _, result = analyze_sample("heap")
    reads = _source(result, kind="stdin_read")
    assert reads
    src = reads[0]
    assert src.confidence == "low"
    assert src.target_buffer.startswith("reg:")
    assert "堆" in src.notes or "间接" in src.notes
    assert any("未建模" in w and "TaintPath" in w for w in result.warnings)
    assert not [p for p in result.paths if p.source == src.id]


def test_argv_source_tracks_pointer_with_limitations(analyze_sample):
    _, _, _, result = analyze_sample("argv_use")
    paths = [p for p in result.paths if p.source_module == "static"]
    assert paths
    p = paths[0]
    assert p.confidence == "low"
    joined = "\n".join(p.limitations)
    assert "argv" in joined
    assert "未建模复杂指针别名" in joined or "argv 参数区" in joined
