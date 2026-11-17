// 作者：LHF；创建时间：2026-11-17。将任务、协作进度和最终报告转换为可阅读的节点视图。
const reviewWorkflow = (() => {
  // 概览最多展示四条同类记录，节点 JSON 保留所有条目。
  const overviewLimit = 4;
  const stageLabels = {
    queue: "排队", planning: "解析变更", executing: "执行审查",
    scanner: "规则扫描", delegate: "Lead 分派", workers: "Worker 审查",
    assess: "Lead 复核", revision: "Worker 返工", critic: "Critic 盲审",
    finalize: "Lead 裁决", gate: "质量门禁", reviewing: "生成报告",
  };
  const statusLabels = {
    pending: "待执行", running: "进行中", completed: "已完成",
    partial: "部分失败", failed: "失败", cancelled: "已取消", skipped: "已跳过",
  };
  const riskLabels = { critical: "严重", high: "高", medium: "中", low: "低", normal: "普通" };
  const gateLabels = { format: "格式", evidence: "证据", confidence: "置信度", release: "发布" };
  const stageByState = { PENDING: "queue", PLANNING: "planning", EXECUTING: "executing", REVIEWING: "reviewing" };
  const array = (value) => Array.isArray(value) ? value : [];
  const hasFields = (value) => value && Object.keys(value).length > 0;

  // 从已保存的结果判断完成状态。历史任务缺少细分进度时，回退到任务状态。
  function model(task) {
    const live = task.review_progress;
    const report = task.report;
    // 运行期间读取检查点的协作进度，报告落库后以报告中的协作结果为准。
    const data = report?.collaboration || live || {};
    const execution = report?.execution || {};
    const trace = array(task.trace);
    const stopped = task.state === "FAILED" || task.state === "CANCELLED";
    // 任务进入失败或取消终态后，用最近的阶段轨迹定位停止的节点。
    const lastTrace = trace.findLast((event) => stageByState[event.state]);
    const phase = stopped ? lastTrace?.state || "PLANNING" : task.state;
    const roleTrace = (role, match = () => true) => array(execution.agent_traces?.[role]).filter(match);
    const assignments = array(data.assignments);
    // 裁决使用最新的 Worker 结果。若返工覆盖了首轮输出，从单独保存的首轮记录补齐。
    const firstResults = [...array(data.worker_results).filter((result) => !result.revision_round),
      ...array(data.initial_worker_results)];
    // 返工输出可能同时出现在 Worker 最新结果和返工记录中，按运行 ID 去重。
    const revisionResults = [...new Map([
      ...array(data.worker_results).filter((result) => result.revision_round > 0),
      ...array(data.revision_results),
    ].map((result) => [result.run_id, result])).values()];
    const assessments = array(data.lead?.assessments);
    const revisionRequests = array(data.revision_requests ?? assessments[0]?.revision_requests);
    const decisions = array(data.critic_decisions);
    // 优先采用运行时配置，其次查询最终报告和任务输入。空角色列表表示使用默认配置。
    const criticEnabled = data.critic_enabled ?? (Array.isArray(data.roles)
      ? data.roles.includes("critic")
      : !array(task.input?.enabled_agents).length || task.input.enabled_agents.includes("critic"));
    const detailed = report ? data.protocol === "lead-workers" : Boolean(live || task.input?.mode === "agentic");
    const liveStage = live?.active_node;
    const active = task.state === "SUCCESS" ? "reviewing"
      : phase === "EXECUTING" && Object.hasOwn(stageLabels, liveStage)
        ? liveStage : stageByState[phase] || "queue";
    const workerStatus = (results, done) => {
      if (!done) return "pending";
      const failed = results.filter((item) => item.status === "failed").length;
      return failed ? (failed === results.length ? "failed" : "partial") : "completed";
    };
    const nodes = [];
    const add = (id, status, payload, summary) => {
      // 终止事件只标记当时正在运行的节点，保留其他节点的独立结果。
      if (id === active && task.state !== "SUCCESS") {
        status = stopped ? task.state.toLowerCase() : "running";
      }
      nodes.push({ id, title: stageLabels[id], status, payload, summary });
    };
    const phaseEvents = (state) => trace.filter((event) => event.state === state);
    const lastMessage = (state, fallback) => phaseEvents(state).at(-1)?.message || fallback;
    const files = array(report?.files_reviewed);
    add("queue", phase === "PENDING" ? "pending" : "completed", {
      created_at: task.created_at, trace: phaseEvents("PENDING"),
    }, note(task.state === "PENDING" ? "任务正在等待执行。" : "任务已离开队列。"));
    add("planning", trace.some((event) => ["EXECUTING", "REVIEWING", "SUCCESS"].includes(event.state))
      || report ? "completed" : "pending", {
      trace: phaseEvents("PLANNING"), ...(report ? { files_reviewed: files } : {}),
    }, note(files.length ? `解析了 ${files.length} 个变更文件`
      : lastMessage("PLANNING", "解析 Diff 并定位变更行。")));
    // 尚未取得细分进度或旧任务没有此记录时，只显示已知的执行阶段。
    if (!detailed || (phase === "EXECUTING" && active === "executing")) {
      add("executing", report || phaseEvents("REVIEWING").length ? "completed" : "pending", {
        trace: phaseEvents("EXECUTING"), ...(!detailed ? { collaboration: task.collaboration } : {}),
      }, note(lastMessage("EXECUTING", "执行审查并收集候选问题。")));
    }
    if (detailed) {
      const scanned = live?.scanner_complete || Number.isInteger(data.scanner_findings);
      const scanResults = data.scanner_results;
      add("scanner", scanned ? "completed" : "pending", {
        findings_count: data.scanner_findings ?? (scanned ? array(scanResults).length : undefined),
        findings: scanResults,
        tools: array(execution.tool_call_log).filter((call) => call.role === "agentic-scanner"),
      }, scanned ? note(`找到 ${data.scanner_findings ?? array(scanResults).length} 条候选问题`)
        + (Array.isArray(scanResults) ? renderFindings(scanResults) : "") : note("扫描变更并收集代码证据。"));

      const delegated = hasFields(data.lead?.delegation);
      add("delegate", delegated ? "completed" : "pending", {
        delegation: data.lead?.delegation, assignments,
        trace: roleTrace("lead-session", (event) => event.phase === "delegate" || event.event === "assignment_created"),
      }, delegated ? note(`${assignments.length} 项分派 · ${labelRisk(data.risk_level)}风险`)
        + renderAssignments(assignments) : note("Lead 根据扫描结果分配审查任务。"));

      // 旧报告可能只保存覆盖后的结果。存在返工记录也说明该分派已结束首轮。
      const firstDone = assignments.length > 0 && assignments.every((assignment) =>
        [...firstResults, ...revisionResults].some((item) => item.assignment_id === assignment.assignment_id));
      const firstActive = active === "workers" && !stopped;
      add("workers", delegated && !assignments.length ? "skipped" : workerStatus(firstResults, firstDone), {
        assignments, worker_results: firstResults,
        trace: roleTrace("lead-session", (event) => event.event === "worker_reported" && !event.revision_round),
      }, assignments.length ? renderWorkers(assignments, firstResults, firstActive, firstDone)
        : note(delegated ? "本任务未分派 Worker。" : "查看每个 Worker 的状态与候选问题。"));

      // 复核和返工取决于实际风险和分派，展示发生过的可选节点。
      if (data.risk_level === "high" || assessments.length) {
        add("assess", assessments.length ? "completed" : "pending", { assessments },
          assessments.length ? note(`Lead 提出 ${revisionRequests.length} 项返工要求`)
            + renderAssignments(revisionRequests) : note("Lead 检查首轮结果是否需要补充证据。"));
      }
      if (revisionRequests.length || revisionResults.length || liveStage === "revision") {
        const revisionTargets = revisionRequests.length ? revisionRequests : revisionResults;
        const revisionDone = revisionTargets.every((item) =>
          revisionResults.some((result) => result.assignment_id === item.assignment_id));
        add("revision", workerStatus(revisionResults, revisionDone), {
          revision_requests: revisionRequests, revision_results: revisionResults,
          trace: roleTrace("lead-session", (event) => event.revision_round || event.event === "revision_completed"),
        }, renderWorkers(revisionTargets, revisionResults, active === "revision" && !stopped, revisionDone));
      }

      const criticDone = criticEnabled && (live?.critic_complete || Boolean(report));
      add("critic", !criticEnabled ? "skipped" : criticDone ? "completed" : "pending", {
        decisions: criticEnabled ? decisions : [], trace: roleTrace("critic"),
      }, criticDone ? renderDecisions(decisions)
        : note(criticEnabled ? "对候选问题逐条盲审。" : "本任务未启用 Critic。"));

      const final = data.lead?.final;
      const finalized = hasFields(final);
      add("finalize", finalized ? "completed" : "pending", { decision: final,
        trace: roleTrace("lead-session", (event) => event.phase === "finalize"),
      }, finalized ? note(`采纳 ${data.accepted_findings ?? array(final.accepted_finding_indices).length} 条候选问题`)
        + (final.resolution_summary ? note(final.resolution_summary) : "") : note("Lead 结合盲审意见作出最终裁决。"));

      // 生成报告发生在质量门禁之后，报告落库前可据此确认门禁已结束。
      const gates = execution.gates;
      add("gate", gates || phase === "REVIEWING" ? "completed" : "pending", {
        gates, rejected_findings: execution.rejected_findings, trace: roleTrace("evidence-gate"),
      }, gates ? note(`通过 ${gates.accepted ?? 0} 条 · 拦截 ${gates.rejected ?? 0} 条`) + renderGates(gates)
        : note("核对定位、证据、置信度和发布条件。"));
    }
    add("reviewing", report ? "completed" : "pending", {
      trace: [...phaseEvents("REVIEWING"), ...phaseEvents("SUCCESS")],
      ...(report ? { risk: report.risk, findings_count: array(report.findings).length } : {}),
    }, note(report?.summary || "整理通过门禁的问题并生成最终报告。"));
    return { nodes, active, stopped };
  }

  // 只把外部值插入文本位置，避免模型和仓库中的内容被解析为 HTML。
  const note = (text) => `<p class="review-note">${escapeHtml(text)}</p>`;
  const labelRisk = (value) => Object.hasOwn(riskLabels, value) ? riskLabels[value] : "未知";
  const overflowNote = (count) => count > overviewLimit ? note(`其余 ${count - overviewLimit} 项可在 JSON 详情中查看。`) : "";

  function renderAssignments(assignments) {
    return `<ul class="review-items">${assignments.slice(0, overviewLimit).map((item) =>
      `<li><strong>${escapeHtml(item.worker || item.assignment_id)}</strong>
        <p>${escapeHtml(item.objective || item.guidance || "")}</p>
        ${item.files?.length ? `<small>${item.files.length} 个关注文件</small>` : ""}</li>`).join("")}</ul>`
      + overflowNote(assignments.length);
  }

  function renderWorkers(assignments, results, active, done) {
    const byAssignment = new Map(results.map((item) => [item.assignment_id, item]));
    // 并行运行时显示各分派的实际状态，单个失败不影响其他分派的展示。
    return `<ul class="review-items review-workers">${assignments.map((assignment) => {
      const result = byAssignment.get(assignment.assignment_id);
      const status = result?.status === "failed" ? "failed" : result ? "completed" : active ? "running" : "pending";
      const label = done && !result ? "未保留首轮结果" : statusLabels[status];
      const findings = array(result?.findings);
      return `<li><div class="review-line"><strong>${escapeHtml(assignment.worker || result?.worker || "Worker")}</strong>
        <span class="review-status is-${status}">${label}</span></div>
        <small>${escapeHtml(assignment.assignment_id)}${result ? ` · ${findings.length} 条候选问题` : ""}</small>
        ${assignment.guidance ? note(assignment.guidance) : ""}
        ${result?.error ? note(result.error) : result ? renderFindings(findings) : ""}</li>`;
    }).join("")}</ul>`;
  }

  function renderDecisions(decisions) {
    const accepted = decisions.filter((decision) => decision.accepted).length;
    return note(`${decisions.length} 条裁决 · 接受 ${accepted} 条 · 驳回 ${decisions.length - accepted} 条`)
      + `<ul class="review-items">${decisions.slice(0, overviewLimit).map((decision) => `<li>
        <strong>候选 #${escapeHtml(Number(decision.finding_index) + 1)} · ${decision.accepted ? "接受" : "驳回"}</strong>
        ${array(decision.objections).length ? note(decision.objections.join("；")) : ""}</li>`).join("")}</ul>`
      + overflowNote(decisions.length);
  }

  function renderGates(gates) {
    return `<ul class="review-metrics">${Object.entries(gateLabels).filter(([key]) => gates[key]).map(([key, label]) =>
      `<li>${label}<b>拦截 ${escapeHtml(gates[key].rejected ?? 0)} 条</b></li>`).join("")}</ul>`;
  }

  // 报告展开全部问题；节点概览限制条数，完整原始结果由详情入口保留。
  function renderFindings(findings, full = false) {
    if (!findings.length) return note(full ? "没有通过门禁的问题。" : "没有发现候选问题。");
    return `<ul class="review-items review-findings">${(full ? findings : findings.slice(0, overviewLimit)).map((finding) => {
      const severity = Object.hasOwn(riskLabels, finding.severity) ? finding.severity : "unknown";
      const location = [finding.path, finding.line].filter(Boolean).join(":");
      const sections = [["说明", finding.explanation], ["证据", finding.evidence],
        ["修复建议", finding.fix], ["测试建议", finding.test]];
      return `<li>
        <div class="review-line"><strong>${escapeHtml(finding.title || finding.rule_id || "未命名问题")}</strong>
          <span class="review-risk is-${severity}">${labelRisk(severity)}</span></div>
        <small>${escapeHtml([location, finding.rule_id].filter(Boolean).join(" · "))}</small>
        ${full ? `<dl>${sections.filter(([, value]) => value).map(([label, value]) =>
          `<div><dt>${label}</dt><dd>${escapeHtml(value)}</dd></div>`).join("")}</dl>` : ""}
      </li>`;
    }).join("")}</ul>` + (full ? "" : overflowNote(findings.length));
  }

  function renderStages({ nodes, active, stopped }, selected) {
    return nodes.map((node, index) => `<li><button type="button" class="workflow-step is-${node.status}"
      data-review-node="${node.id}" aria-controls="workflow-node" aria-pressed="${node.id === selected}"
      ${node.id === active && node.status === "running" ? 'aria-current="step"' : ""}>
      <span class="step-index">${String(index + 1).padStart(2, "0")}</span>
      <strong>${node.title}</strong>
      <small>${nodeStatusLabel(node, stopped)}</small>
    </button></li>`).join("");
  }

  function nodeStatusLabel(node, stopped) {
    if (node.id === "queue" && node.status === "running") return "等待中";
    if (stopped && node.status === "pending") return "未执行";
    return statusLabels[node.status];
  }

  function renderNode(node, task, active, stopped) {
    const error = task.error && node.id === active && node.status === "failed" ? note(task.error) : "";
    return `<div class="review-line"><div class="review-line">
      <h4>${node.title}</h4><span class="review-status is-${node.status}">${nodeStatusLabel(node, stopped)}</span>
      </div><button type="button" class="review-link" data-review-json="node">查看节点 JSON</button></div>
      ${error}${node.summary}`;
  }

  function renderReport(report, state) {
    if (!report) return note(state === "FAILED" || state === "CANCELLED"
      ? "审查已停止，未生成最终报告。" : "最终报告将在审查完成后显示。");
    const findings = array(report.findings);
    const files = array(report.files_reviewed);
    const risk = Object.hasOwn(riskLabels, report.risk) ? report.risk : "unknown";
    return `<div class="review-line">
      <span class="review-risk is-${risk}">${labelRisk(risk)}风险</span>
      <small class="muted">审查 ${files.length} 个文件 · ${findings.length} 条问题</small></div>
      ${report.summary ? note(report.summary) : ""}
      ${renderFindings(findings, true)}
      ${files.length ? `<details class="review-files"><summary>查看已审查文件（${files.length}）</summary>
        <ul>${files.map((file) => `<li>${escapeHtml(file)}</li>`).join("")}</ul></details>` : ""}`;
  }

  return { model, renderStages, renderNode, renderReport };
})();
