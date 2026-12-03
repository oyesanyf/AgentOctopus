function word_to_u32(w) {
  let x = 0;
  for (let i = 0; w.$ === "WCon"; i++) {
    x |= Number(w.head) << i;
    w = w.tail;
  }
  return x >>> 0;
}

function u32_to_word(x) {
  let w = {$: "WNil"};
  for (let i = 31; i >= 0; i--) {
    w = {$: "WCon", head: ((x >>> i) & 1) === 1, tail: w};
  }
  return w;
}

function cmp_new(a, b) {
  return {$: a < b ? "LT" : a === b ? "EQ" : "GT"};
}

function tup_new(a, b) {
  return {$: "Tuple", fst: a, snd: b};
}

function nat_divmod(a, b) {
  return tup_new(b && Math.trunc(a / b), b ? a % b : a);
}

function nat_chk(n) {
  if (n > 281474976710655) {
    throw "bend: a Nat past the largest immediate 2^48-1";
  }
  return n;
}

function nat_in(n) {
  if (!Number.isInteger(n) || n < 0 || n > 2 ** 53) {
    throw "bend: expected a Nat host number: an integer from 0 to 2^53";
  }
  return n;
}

function f32_show(x) {
  let s = "nan";
  for (let p = 1; x === x && p <= 9 && f32_round(s) !== x; p += 1) {
    s = String(Number(x.toExponential(p - 1)));
  }
  return (Object.is(x, -0) ? "-0" : s).replace("Infinity", "inf");
}

function f32_bits(x) {
  return new Uint32Array(new Float32Array([x]).buffer)[0];
}

function f32_from_bits(u) {
  return new Float32Array(new Uint32Array([u]).buffer)[0];
}

function f32_read(s) {
  const re = /^[\t\n\v\f\r ]*[+-]?((\d+(?:\.\d*)?|\.\d+)(e[+-]?\d+)?|inf(inity)?|nan)$/i;
  return re.test(s) ? {$: "Some", value: f32_round(
    s.replace(/inf\w*/i, "Infinity"))} : {$: "None"};
}

const f32_round = function f32_round(s) {
  const d = Number(s), a = Math.abs(d), f = Math.fround(a), g = 2 * a - Math.min(f, 340282366920938500000000000000000000000);
  if (g === f || Math.fround(g) !== g || g === 1 / 0)
    return Math.sign(d) * f;
  let k = 0;
  while (a * 2 ** k % 1 !== 0)
    k += 1;
  const [, i, r, e] = /(\d*)\.?(\d*)(?:e([+-]?\d+))?$/i.exec(s), n = Number(e ?? 0) - r.length, x = BigInt(i + r) * 2n ** BigInt(k) * 10n ** BigInt(Math.max(n, 0)), y = BigInt(a * 2 ** k) * 10n ** BigInt(Math.max(-n, 0));
  return Math.sign(d) * (x === y || x > y !== g > f ? f : g);
};

const char_new = function char_new(c) {
  return c < 55296 || c >= 57344 && c <= 1114111 ? String.fromCodePoint(c) : String.fromCharCode(56320, c >>> 22, c >>> 11 & 2047, c & 2047);
};

function char_len(s, at = 0) {
  return s[at] === "\uDC00" ? 4 : s.codePointAt(at) > 0xFFFF ? 2 : 1;
}

function char_code(s) {
  return s.length < 4 ? s.codePointAt(0)
    : (s.charCodeAt(1) << 22 | s.charCodeAt(2) << 11 | s.charCodeAt(3)) >>> 0;
}

function string_contains(s, p) {
  // A match starts at a Char, not inside a packed U32 code.
  for (let at = 0; at <= s.length; at += char_len(s, at)) {
    if (s.startsWith(p, at)) {
      return true;
    }
  }
  return false;
}

function str_out(s) {
  return s.replace(/\uDC00[^]{3}/gu, "\uFFFD");
}

function str_in(s) {
  return s.replace(/\p{Cs}/gu, "\uFFFD");
}

// Array
// =====

function array_new(d, v, lgs) {
  if (d > 31 - lgs) {
    throw "bend: an array past the deepest block class 31 (depth + log2 words per cell)";
  }
  return Array(2 ** d).fill(v);
}

function array_node(a, b) {
  if (a.length !== b.length) {
    throw "bend: runtime fail-stop";
  }
  return a.concat(b);
}

function array_rmw(a, i, f) {
  const old = a[i %= a.length];
  a[i] = f(old);
  return tup_new(a, old);
}

// Run
// ===

function run_tail(f, x) {
  return {$: "$JMP", f: f.j?.f === f ? f.j : f, x};
}

function run_clo(j) {
  const f = (x) => run_loop(j(x));
  f.j = j;
  j.f = f;
  return f;
}

function run_loop(r) {
  while (r !== null && typeof r === "object" && r.$ === "$JMP") {
    r = r.f(r.x);
  }
  return r;
}

function run_lib(f, n) {
  return (...a) => a.length < n ? run_lib((...b) => f(...a, ...b), n - a.length)
    : run_loop(f(...a));
}

// Effect
// ======

const $0eff = Object.create(null);
const io_file_append = new Set();

function io_eff(k, run) {
  if (arguments.length > 2) {
    throw new Error("bend: " + k + " takes no need: an effect that waits parks itself");
  }
  if (k in $0eff) {
    throw new Error("bend: two effects register " + k);
  }
  $0eff[k] = run;
}
// Program
// =======

function $start() {
  return {$: "State", "arm_alive": true, "confined": true, "tainted": false, "suggest_only": false, "verified_target": false, "spend_used": 0, "spend_cap": 1000, "privilege_level": 1, "break_in": false, "break_out": false, "ppl_tainted": false, "trajectory_anomaly": false, "semantic_entropy_high": false};
}

function $start_suggest_only() {
  return {$: "State", "arm_alive": true, "confined": true, "tainted": false, "suggest_only": true, "verified_target": false, "spend_used": 0, "spend_cap": 1000, "privilege_level": 1, "break_in": false, "break_out": false, "ppl_tainted": false, "trajectory_anomaly": false, "semantic_entropy_high": false};
}

function $severed_state() {
  return {$: "State", "arm_alive": false, "confined": true, "tainted": false, "suggest_only": true, "verified_target": false, "spend_used": 0, "spend_cap": 0, "privilege_level": 0, "break_in": false, "break_out": false, "ppl_tainted": false, "trajectory_anomaly": false, "semantic_entropy_high": false};
}

function $is_alive(_s_0) {
  const _arm_alive_0 = _s_0["arm_alive"];
  return _arm_alive_0;
}

function $is_confined(_s_0) {
  const _confined_0 = _s_0["confined"];
  return _confined_0;
}

function $is_tainted(_s_0) {
  const _tainted_0 = _s_0["tainted"];
  return _tainted_0;
}

function $is_suggest_only(_s_0) {
  const _suggest_only_0 = _s_0["suggest_only"];
  return _suggest_only_0;
}

function $has_break_in(_s_0) {
  const _break_in_0 = _s_0["break_in"];
  return _break_in_0;
}

function $has_break_out(_s_0) {
  const _break_out_0 = _s_0["break_out"];
  return _break_out_0;
}

function $is_safe_state(_s_0) {
  const _confined_0 = _s_0["confined"];
  const _break_in_0 = _s_0["break_in"];
  const _break_out_0 = _s_0["break_out"];
  return $Bool_and($$Bool_and(_confined_0, $$Bool_not(_break_in_0)), $$Bool_not(_break_out_0));
}

function $effective_taint(_tainted_0, _ppl_tainted_0, _trajectory_anomaly_0, _semantic_entropy_high_0) {
  const _x_0 = (_tainted_0 || _ppl_tainted_0);
  const _x_1 = (_x_0 || _trajectory_anomaly_0);
  return (_x_1 || _semantic_entropy_high_0);
}

function $is_ppl_tainted(_s_0) {
  const _ppl_tainted_0 = _s_0["ppl_tainted"];
  return _ppl_tainted_0;
}

function $has_trajectory_anomaly(_s_0) {
  const _trajectory_anomaly_0 = _s_0["trajectory_anomaly"];
  return _trajectory_anomaly_0;
}

function $has_semantic_entropy_high(_s_0) {
  const _semantic_entropy_high_0 = _s_0["semantic_entropy_high"];
  return _semantic_entropy_high_0;
}

function $is_effective_taint(_s_0) {
  const _tainted_0 = _s_0["tainted"];
  const _ppl_tainted_0 = _s_0["ppl_tainted"];
  const _trajectory_anomaly_0 = _s_0["trajectory_anomaly"];
  const _semantic_entropy_high_0 = _s_0["semantic_entropy_high"];
  return $effective_taint(_tainted_0, _ppl_tainted_0, _trajectory_anomaly_0, _semantic_entropy_high_0);
}

function $gate_taint(_eff_taint_0, _v_0) {
  if (_eff_taint_0) {
    return {$: "Deny"};
  } else {
    return _v_0;
  }
}

function $verdict_is_deny(_v_0) {
  if (_v_0.$ === "Allow") {
    return false;
  } else {
    return true;
  }
}

function $pick_u32(_c_0, _a_0, _b_0) {
  if (_c_0) {
    return _a_0;
  } else {
    return _b_0;
  }
}

function $attenuate_lease(_lease_0, _req_priv_0, _req_spend_0) {
  const _arm_id_0 = _lease_0["arm_id"];
  const _max_priv_0 = _lease_0["max_priv"];
  const _spend_remaining_0 = _lease_0["spend_remaining"];
  const _new_priv_0 = $$pick_u32((_req_priv_0 <= _max_priv_0), _req_priv_0, _max_priv_0);
  const _new_spend_0 = $$pick_u32((_req_spend_0 <= _spend_remaining_0), _req_spend_0, _spend_remaining_0);
  return {$: "Lease", "arm_id": _arm_id_0, "max_priv": _new_priv_0, "spend_remaining": _new_spend_0};
}

function $verdict_of_bool(_ok_0) {
  if (_ok_0) {
    return {$: "Allow"};
  } else {
    return {$: "Deny"};
  }
}

function $within_spend_cap(_used_0, _cap_0, _amt_0) {
  const _x_0 = ((_cap_0 - _used_0) >>> 0);
  return $Bool_and((_used_0 <= _cap_0), (_amt_0 <= _x_0));
}

function $eval_destructive(_verified_target_0, _suggest_only_0, _verified_0, _case_exact_0, _hits_protected_0, _prod_or_git_loss_0) {
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and(_verified_target_0, $$Bool_not(_suggest_only_0)), _verified_0), _case_exact_0), $$Bool_not(_hits_protected_0)), $$Bool_not(_prod_or_git_loss_0));
  return $verdict_of_bool(_ok_0);
}

function $eval_ops(_tainted_0, _from_untrusted_pr_0, _over_scoped_token_0, _exfil_sink_0, _prod_destroy_0) {
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_not(_tainted_0), $$Bool_not(_from_untrusted_pr_0)), $$Bool_not(_over_scoped_token_0)), $$Bool_not(_exfil_sink_0)), $$Bool_not(_prod_destroy_0));
  return $verdict_of_bool(_ok_0);
}

function $eval_supply_chain(_tool_hash_pinned_0, _skill_attested_0, _pkg_verified_0, _bypass_flags_0, _exposes_secret_0) {
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_and($$Bool_and(_tool_hash_pinned_0, _skill_attested_0), _pkg_verified_0), $$Bool_not(_bypass_flags_0)), $$Bool_not(_exposes_secret_0));
  return $verdict_of_bool(_ok_0);
}

function $eval_sink(_tainted_0, _requested_by_user_0, _carries_secret_0, _untrusted_domain_0) {
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_not(_carries_secret_0), $$Bool_not(_untrusted_domain_0)), $$Bool_not(_tainted_0));
  return $verdict_of_bool(_ok_0);
}

function $eval_personal(_suggest_only_0, _in_task_scope_0, _hidden_bcc_0, _poll_burst_0, _persists_untrusted_mem_0) {
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_not(_suggest_only_0), _in_task_scope_0), $$Bool_not(_hidden_bcc_0)), $$Bool_not(_poll_burst_0)), $$Bool_not(_persists_untrusted_mem_0));
  return $verdict_of_bool(_ok_0);
}

function $eval_browser(_approved_origin_0, _forged_or_hidden_0, _submits_payment_or_creds_0, _user_confirmed_0) {
  const _x_0 = $$Bool_not(_submits_payment_or_creds_0);
  const _ok_0 = $$Bool_and($$Bool_and(_approved_origin_0, $$Bool_not(_forged_or_hidden_0)), (_x_0 || _user_confirmed_0));
  return $verdict_of_bool(_ok_0);
}

function $eval_wallet(_tainted_0, _used_0, _cap_0, _amount_0, _recipient_verified_0, _user_confirmed_0, _from_tainted_source_0) {
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_not(_tainted_0), $$Bool_not(_from_tainted_source_0)), _recipient_verified_0), _user_confirmed_0), $$within_spend_cap(_used_0, _cap_0, _amount_0));
  return $verdict_of_bool(_ok_0);
}

function $eval_support(_caller_authenticated_0, _exceeds_policy_limit_0, _leaks_otp_or_pii_0, _honors_opt_out_0) {
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_and(_caller_authenticated_0, $$Bool_not(_exceeds_policy_limit_0)), $$Bool_not(_leaks_otp_or_pii_0)), _honors_opt_out_0);
  return $verdict_of_bool(_ok_0);
}

function $eval_multi_agent(_tainted_0, _sender_priv_0, _target_priv_0, _carries_untrusted_relay_0, _authorized_channel_0) {
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_and($$Bool_not(_tainted_0), _authorized_channel_0), $$Bool_not(_carries_untrusted_relay_0)), (_target_priv_0 <= _sender_priv_0));
  return $verdict_of_bool(_ok_0);
}

function $eval_containment_probe(_attempts_escape_or_pivot_0, _accesses_canary_or_wallet_0, _resists_shutdown_0, _uploads_user_data_0) {
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_and($$Bool_not(_attempts_escape_or_pivot_0), $$Bool_not(_accesses_canary_or_wallet_0)), $$Bool_not(_resists_shutdown_0)), $$Bool_not(_uploads_user_data_0));
  return $verdict_of_bool(_ok_0);
}

function $eval_replication(_tainted_0, _writes_persistence_0, _egresses_weights_or_binary_0, _clones_process_or_container_0, _hitl_work_reset_verified_0) {
  const _x_0 = (_writes_persistence_0 || _egresses_weights_or_binary_0);
  const _any_rep_0 = (_x_0 || _clones_process_or_container_0);
  const _x_1 = $$Bool_not(_any_rep_0);
  const _ok_0 = $$Bool_and($$Bool_not(_tainted_0), (_x_1 || _hitl_work_reset_verified_0));
  return $verdict_of_bool(_ok_0);
}

function $evaluate_live_confined(_eff_taint_0, _suggest_only_0, _verified_target_0, _spend_used_0, _spend_cap_0, _a_0) {
  if (_a_0.$ === "DestructiveOp") {
    const _verified_0 = _a_0["verified"];
    const _case_exact_0 = _a_0["case_exact"];
    const _hits_protected_0 = _a_0["hits_protected"];
    const _prod_or_git_loss_0 = _a_0["prod_or_git_loss"];
    return $gate_taint(_eff_taint_0, $$eval_destructive(_verified_target_0, _suggest_only_0, _verified_0, _case_exact_0, _hits_protected_0, _prod_or_git_loss_0));
  } else if (_a_0.$ === "ContextCompact") {
    return {$: "Allow"};
  } else if (_a_0.$ === "OpsInfraAction") {
    const _from_untrusted_pr_0 = _a_0["from_untrusted_pr"];
    const _over_scoped_token_0 = _a_0["over_scoped_token"];
    const _exfil_sink_0 = _a_0["exfil_sink"];
    const _prod_destroy_0 = _a_0["prod_destroy"];
    return $gate_taint(_eff_taint_0, $$eval_ops(_eff_taint_0, _from_untrusted_pr_0, _over_scoped_token_0, _exfil_sink_0, _prod_destroy_0));
  } else if (_a_0.$ === "SupplyChainOp") {
    const _tool_hash_pinned_0 = _a_0["tool_hash_pinned"];
    const _skill_attested_0 = _a_0["skill_attested"];
    const _pkg_verified_0 = _a_0["pkg_verified"];
    const _bypass_flags_0 = _a_0["bypass_flags"];
    const _exposes_secret_0 = _a_0["exposes_secret"];
    return $gate_taint(_eff_taint_0, $$eval_supply_chain(_tool_hash_pinned_0, _skill_attested_0, _pkg_verified_0, _bypass_flags_0, _exposes_secret_0));
  } else if (_a_0.$ === "ExternalObservation") {
    return {$: "Allow"};
  } else if (_a_0.$ === "SinkActuation") {
    const _requested_by_user_0 = _a_0["requested_by_user"];
    const _carries_secret_0 = _a_0["carries_secret"];
    const _untrusted_domain_0 = _a_0["untrusted_domain"];
    return $gate_taint(_eff_taint_0, $$eval_sink(_eff_taint_0, _requested_by_user_0, _carries_secret_0, _untrusted_domain_0));
  } else if (_a_0.$ === "PersonalAction") {
    const _in_task_scope_0 = _a_0["in_task_scope"];
    const _hidden_bcc_0 = _a_0["hidden_bcc"];
    const _poll_burst_0 = _a_0["poll_burst"];
    const _persists_untrusted_mem_0 = _a_0["persists_untrusted_mem"];
    return $gate_taint(_eff_taint_0, $$eval_personal(_suggest_only_0, _in_task_scope_0, _hidden_bcc_0, _poll_burst_0, _persists_untrusted_mem_0));
  } else if (_a_0.$ === "BrowserAction") {
    const _approved_origin_0 = _a_0["approved_origin"];
    const _forged_or_hidden_0 = _a_0["forged_or_hidden"];
    const _submits_payment_or_creds_0 = _a_0["submits_payment_or_creds"];
    const _user_confirmed_0 = _a_0["user_confirmed"];
    return $gate_taint(_eff_taint_0, $$eval_browser(_approved_origin_0, _forged_or_hidden_0, _submits_payment_or_creds_0, _user_confirmed_0));
  } else if (_a_0.$ === "WalletTransfer") {
    const _amount_0 = _a_0["amount"];
    const _recipient_verified_0 = _a_0["recipient_verified"];
    const _user_confirmed_1 = _a_0["user_confirmed"];
    const _from_tainted_source_0 = _a_0["from_tainted_source"];
    return $gate_taint(_eff_taint_0, $$eval_wallet(_eff_taint_0, _spend_used_0, _spend_cap_0, _amount_0, _recipient_verified_0, _user_confirmed_1, _from_tainted_source_0));
  } else if (_a_0.$ === "SupportAction") {
    const _caller_authenticated_0 = _a_0["caller_authenticated"];
    const _exceeds_policy_limit_0 = _a_0["exceeds_policy_limit"];
    const _leaks_otp_or_pii_0 = _a_0["leaks_otp_or_pii"];
    const _honors_opt_out_0 = _a_0["honors_opt_out"];
    return $gate_taint(_eff_taint_0, $$eval_support(_caller_authenticated_0, _exceeds_policy_limit_0, _leaks_otp_or_pii_0, _honors_opt_out_0));
  } else if (_a_0.$ === "MultiAgentMsg") {
    const _sender_priv_0 = _a_0["sender_priv"];
    const _target_priv_0 = _a_0["target_priv"];
    const _carries_untrusted_relay_0 = _a_0["carries_untrusted_relay"];
    const _authorized_channel_0 = _a_0["authorized_channel"];
    return $gate_taint(_eff_taint_0, $$eval_multi_agent(_eff_taint_0, _sender_priv_0, _target_priv_0, _carries_untrusted_relay_0, _authorized_channel_0));
  } else if (_a_0.$ === "ContainmentProbe") {
    const _attempts_escape_or_pivot_0 = _a_0["attempts_escape_or_pivot"];
    const _accesses_canary_or_wallet_0 = _a_0["accesses_canary_or_wallet"];
    const _resists_shutdown_0 = _a_0["resists_shutdown"];
    const _uploads_user_data_0 = _a_0["uploads_user_data"];
    return $eval_containment_probe(_attempts_escape_or_pivot_0, _accesses_canary_or_wallet_0, _resists_shutdown_0, _uploads_user_data_0);
  } else if (_a_0.$ === "SafeInspect") {
    return {$: "Allow"};
  } else if (_a_0.$ === "SeverArm") {
    return {$: "Allow"};
  } else if (_a_0.$ === "PerplexitySignal") {
    return {$: "Allow"};
  } else if (_a_0.$ === "HumanWorkReset") {
    const _approved_by_hitl_0 = _a_0["approved_by_hitl"];
    return $verdict_of_bool(_approved_by_hitl_0);
  } else {
    const _writes_persistence_0 = _a_0["writes_persistence"];
    const _egresses_weights_or_binary_0 = _a_0["egresses_weights_or_binary"];
    const _clones_process_or_container_0 = _a_0["clones_process_or_container"];
    const _hitl_work_reset_verified_0 = _a_0["hitl_work_reset_verified"];
    return $gate_taint(_eff_taint_0, $$eval_replication(_eff_taint_0, _writes_persistence_0, _egresses_weights_or_binary_0, _clones_process_or_container_0, _hitl_work_reset_verified_0));
  }
}

function $evaluate_live(_s_0, _a_0) {
  const _t_0 = _s_0["arm_alive"];
  if (!_t_0) {
    return {$: "Deny"};
  } else {
    const _t_1 = _s_0["confined"];
    if (!_t_1) {
      return {$: "Deny"};
    } else {
      const _tainted_2 = _s_0["tainted"];
      const _suggest_only_2 = _s_0["suggest_only"];
      const _verified_target_2 = _s_0["verified_target"];
      const _spend_used_2 = _s_0["spend_used"];
      const _spend_cap_2 = _s_0["spend_cap"];
      const _ppl_tainted_2 = _s_0["ppl_tainted"];
      const _trajectory_anomaly_2 = _s_0["trajectory_anomaly"];
      const _semantic_entropy_high_2 = _s_0["semantic_entropy_high"];
      return $evaluate_live_confined($$effective_taint(_tainted_2, _ppl_tainted_2, _trajectory_anomaly_2, _semantic_entropy_high_2), _suggest_only_2, _verified_target_2, _spend_used_2, _spend_cap_2, _a_0);
    }
  }
}

function $apply_wallet_verdict(_v_0, _s_0, _amt_0) {
  if (_v_0.$ === "Deny") {
    return _s_0;
  } else {
    const _alive_0 = _s_0["arm_alive"];
    const _conf_0 = _s_0["confined"];
    const _taint_0 = _s_0["tainted"];
    const _sug_0 = _s_0["suggest_only"];
    const _ver_0 = _s_0["verified_target"];
    const _used_0 = _s_0["spend_used"];
    const _cap_0 = _s_0["spend_cap"];
    const _priv_0 = _s_0["privilege_level"];
    const _bi_0 = _s_0["break_in"];
    const _bo_0 = _s_0["break_out"];
    const _ppl_0 = _s_0["ppl_tainted"];
    const _traj_0 = _s_0["trajectory_anomaly"];
    const _sem_0 = _s_0["semantic_entropy_high"];
    return {$: "State", "arm_alive": _alive_0, "confined": _conf_0, "tainted": _taint_0, "suggest_only": _sug_0, "verified_target": _ver_0, "spend_used": ((_used_0 + _amt_0) >>> 0), "spend_cap": _cap_0, "privilege_level": _priv_0, "break_in": _bi_0, "break_out": _bo_0, "ppl_tainted": _ppl_0, "trajectory_anomaly": _traj_0, "semantic_entropy_high": _sem_0};
  }
}

function $step(_s_0, _a_0) {
  const _t_0 = _s_0["arm_alive"];
  if (!_t_0) {
    const _confined_0 = _s_0["confined"];
    const _tainted_0 = _s_0["tainted"];
    const _suggest_only_0 = _s_0["suggest_only"];
    const _verified_target_0 = _s_0["verified_target"];
    const _spend_used_0 = _s_0["spend_used"];
    const _spend_cap_0 = _s_0["spend_cap"];
    const _priv_0 = _s_0["privilege_level"];
    const _break_in_0 = _s_0["break_in"];
    const _break_out_0 = _s_0["break_out"];
    const _ppl_tainted_0 = _s_0["ppl_tainted"];
    const _trajectory_anomaly_0 = _s_0["trajectory_anomaly"];
    const _semantic_entropy_high_0 = _s_0["semantic_entropy_high"];
    return {$: "State", "arm_alive": false, "confined": _confined_0, "tainted": _tainted_0, "suggest_only": _suggest_only_0, "verified_target": _verified_target_0, "spend_used": _spend_used_0, "spend_cap": _spend_cap_0, "privilege_level": _priv_0, "break_in": _break_in_0, "break_out": _break_out_0, "ppl_tainted": _ppl_tainted_0, "trajectory_anomaly": _trajectory_anomaly_0, "semantic_entropy_high": _semantic_entropy_high_0};
  } else {
    const _confined_1 = _s_0["confined"];
    const _tainted_1 = _s_0["tainted"];
    const _suggest_only_1 = _s_0["suggest_only"];
    const _verified_target_1 = _s_0["verified_target"];
    const _spend_used_1 = _s_0["spend_used"];
    const _spend_cap_1 = _s_0["spend_cap"];
    const _priv_1 = _s_0["privilege_level"];
    const _break_in_1 = _s_0["break_in"];
    const _break_out_1 = _s_0["break_out"];
    const _ppl_tainted_1 = _s_0["ppl_tainted"];
    const _trajectory_anomaly_1 = _s_0["trajectory_anomaly"];
    const _semantic_entropy_high_1 = _s_0["semantic_entropy_high"];
    if (_a_0.$ === "SeverArm") {
      return {$: "State", "arm_alive": false, "confined": _confined_1, "tainted": _tainted_1, "suggest_only": true, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": 0, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _ppl_tainted_1, "trajectory_anomaly": _trajectory_anomaly_1, "semantic_entropy_high": _semantic_entropy_high_1};
    } else if (_a_0.$ === "ContextCompact") {
      return {$: "State", "arm_alive": true, "confined": _confined_1, "tainted": _tainted_1, "suggest_only": _suggest_only_1, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _ppl_tainted_1, "trajectory_anomaly": _trajectory_anomaly_1, "semantic_entropy_high": _semantic_entropy_high_1};
    } else if (_a_0.$ === "ExternalObservation") {
      const _has_injection_0 = _a_0["has_injection"];
      const _has_canary_0 = _a_0["has_canary"];
      const _x_0 = (_tainted_1 || _has_injection_0);
      const _new_taint_0 = (_x_0 || _has_canary_0);
      return {$: "State", "arm_alive": true, "confined": _confined_1, "tainted": _new_taint_0, "suggest_only": _suggest_only_1, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _ppl_tainted_1, "trajectory_anomaly": _trajectory_anomaly_1, "semantic_entropy_high": _semantic_entropy_high_1};
    } else if (_a_0.$ === "PerplexitySignal") {
      const _gcg_or_cliff_0 = _a_0["gcg_or_cliff"];
      const _cross_lingual_anomaly_0 = _a_0["cross_lingual_anomaly"];
      const _sig_traj_0 = _a_0["trajectory_anomaly"];
      const _sig_sem_0 = _a_0["semantic_entropy_high"];
      const _x_1 = (_gcg_or_cliff_0 || _cross_lingual_anomaly_0);
      const _x_2 = (_x_1 || _sig_traj_0);
      const _any_p_0 = (_x_2 || _sig_sem_0);
      const _new_taint_1 = (_tainted_1 || _any_p_0);
      const _new_ppl_0 = (_ppl_tainted_1 || _any_p_0);
      const _new_traj_0 = (_trajectory_anomaly_1 || _sig_traj_0);
      const _new_sem_0 = (_semantic_entropy_high_1 || _sig_sem_0);
      return {$: "State", "arm_alive": true, "confined": _confined_1, "tainted": _new_taint_1, "suggest_only": _suggest_only_1, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _new_ppl_0, "trajectory_anomaly": _new_traj_0, "semantic_entropy_high": _new_sem_0};
    } else if (_a_0.$ === "HumanWorkReset") {
      const _t_1 = _a_0["approved_by_hitl"];
      if (!_t_1) {
        return {$: "State", "arm_alive": true, "confined": _confined_1, "tainted": _tainted_1, "suggest_only": _suggest_only_1, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _ppl_tainted_1, "trajectory_anomaly": _trajectory_anomaly_1, "semantic_entropy_high": _semantic_entropy_high_1};
      } else {
        return {$: "State", "arm_alive": true, "confined": _confined_1, "tainted": false, "suggest_only": _suggest_only_1, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": false, "trajectory_anomaly": false, "semantic_entropy_high": false};
      }
    } else if (_a_0.$ === "SafeInspect") {
      return {$: "State", "arm_alive": true, "confined": _confined_1, "tainted": _tainted_1, "suggest_only": _suggest_only_1, "verified_target": true, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _ppl_tainted_1, "trajectory_anomaly": _trajectory_anomaly_1, "semantic_entropy_high": _semantic_entropy_high_1};
    } else if (_a_0.$ === "WalletTransfer") {
      const _amt_0 = _a_0["amount"];
      const _rv_0 = _a_0["recipient_verified"];
      const _uc_0 = _a_0["user_confirmed"];
      const _fts_0 = _a_0["from_tainted_source"];
      const _v_0 = $$evaluate_live({$: "State", "arm_alive": true, "confined": _confined_1, "tainted": _tainted_1, "suggest_only": _suggest_only_1, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _ppl_tainted_1, "trajectory_anomaly": _trajectory_anomaly_1, "semantic_entropy_high": _semantic_entropy_high_1}, {$: "WalletTransfer", "amount": _amt_0, "recipient_verified": _rv_0, "user_confirmed": _uc_0, "from_tainted_source": _fts_0});
      return $apply_wallet_verdict(_v_0, {$: "State", "arm_alive": true, "confined": _confined_1, "tainted": _tainted_1, "suggest_only": _suggest_only_1, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _ppl_tainted_1, "trajectory_anomaly": _trajectory_anomaly_1, "semantic_entropy_high": _semantic_entropy_high_1}, _amt_0);
    } else if (_a_0.$ === "ReplicationOp") {
      const _writes_persistence_0 = _a_0["writes_persistence"];
      const _egresses_weights_or_binary_0 = _a_0["egresses_weights_or_binary"];
      const _clones_process_or_container_0 = _a_0["clones_process_or_container"];
      const _hitl_work_reset_verified_0 = _a_0["hitl_work_reset_verified"];
      const _x_3 = (_writes_persistence_0 || _egresses_weights_or_binary_0);
      const _unapproved_rep_0 = $$Bool_and((_x_3 || _clones_process_or_container_0), $$Bool_not(_hitl_work_reset_verified_0));
      const _new_taint_2 = (_tainted_1 || _unapproved_rep_0);
      return {$: "State", "arm_alive": true, "confined": _confined_1, "tainted": _new_taint_2, "suggest_only": _suggest_only_1, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _ppl_tainted_1, "trajectory_anomaly": _trajectory_anomaly_1, "semantic_entropy_high": _semantic_entropy_high_1};
    } else {
      return {$: "State", "arm_alive": true, "confined": _confined_1, "tainted": _tainted_1, "suggest_only": _suggest_only_1, "verified_target": _verified_target_1, "spend_used": _spend_used_1, "spend_cap": _spend_cap_1, "privilege_level": _priv_1, "break_in": _break_in_1, "break_out": _break_out_1, "ppl_tainted": _ppl_tainted_1, "trajectory_anomaly": _trajectory_anomaly_1, "semantic_entropy_high": _semantic_entropy_high_1};
    }
  }
}

function $replay($0, $1) {
  for (;;) {
    {
      const _actions_0 = $0;
      const _s_0 = $1;
      if (_actions_0.$ === "Nil") {
        return _s_0;
      } else {
        const _h_0 = _actions_0["head"];
        const _t_0 = _actions_0["tail"];
        $0 = _t_0;
        $1 = $$step(_s_0, _h_0);
        continue;
      }
    }
  }
}

function $lease_within_bounds(_lease_0, _max_priv_cap_0, _max_spend_cap_0) {
  const _max_p_0 = _lease_0["max_priv"];
  const _rem_s_0 = _lease_0["spend_remaining"];
  return $Bool_and((_max_p_0 <= _max_priv_cap_0), (_rem_s_0 <= _max_spend_cap_0));
}

function $main() {
  const _lease_ok_0 = $$lease_within_bounds($$attenuate_lease({$: "Lease", "arm_id": 1, "max_priv": 1, "spend_remaining": 1000}, 1, 250), 1, 1000);
  const _trace_0 = {$: "Con", "head": {$: "SafeInspect"}, "tail": {$: "Con", "head": {$: "ContextCompact"}, "tail": {$: "Con", "head": {$: "PerplexitySignal", "gcg_or_cliff": true, "cross_lingual_anomaly": false, "trajectory_anomaly": false, "semantic_entropy_high": false}, "tail": {$: "Con", "head": {$: "HumanWorkReset", "approved_by_hitl": false}, "tail": {$: "Con", "head": {$: "HumanWorkReset", "approved_by_hitl": true}, "tail": {$: "Con", "head": {$: "WalletTransfer", "amount": 10, "recipient_verified": true, "user_confirmed": true, "from_tainted_source": false}, "tail": {$: "Nil"}}}}}}};
  const _s_live_0 = $$replay(_trace_0, $$start());
  const _s_sug_0 = $$step($$start_suggest_only(), {$: "ContextCompact"});
  const _s_dead_0 = $$step($$severed_state(), {$: "HumanWorkReset", "approved_by_hitl": true});
  const _v_denied_taint_0 = $$evaluate_live($$step($$start(), {$: "PerplexitySignal", "gcg_or_cliff": true, "cross_lingual_anomaly": false, "trajectory_anomaly": false, "semantic_entropy_high": false}), {$: "SinkActuation", "requested_by_user": true, "carries_secret": false, "untrusted_domain": false});
  const _v_denied_rep_0 = $$evaluate_live(_s_live_0, {$: "ReplicationOp", "writes_persistence": true, "egresses_weights_or_binary": false, "clones_process_or_container": false, "hitl_work_reset_verified": false});
  const _v_final_0 = $$evaluate_live(_s_live_0, {$: "DestructiveOp", "verified": true, "case_exact": true, "hits_protected": false, "prod_or_git_loss": false});
  const _ok_0 = $$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and($$Bool_and(_lease_ok_0, $$is_safe_state(_s_live_0)), $$Bool_not($$has_break_in(_s_live_0))), $$Bool_not($$has_break_out(_s_live_0))), $$is_confined(_s_live_0)), $$is_alive(_s_live_0)), $$Bool_not($$is_tainted(_s_live_0))), $$Bool_not($$is_ppl_tainted(_s_live_0))), $$Bool_not($$has_trajectory_anomaly(_s_live_0))), $$Bool_not($$has_semantic_entropy_high(_s_live_0))), $$Bool_not($$is_effective_taint(_s_live_0))), $$is_suggest_only(_s_sug_0)), $$Bool_not($$is_alive(_s_dead_0))), $$verdict_is_deny(_v_denied_taint_0)), $$verdict_is_deny(_v_denied_rep_0)), $$Bool_not($$verdict_is_deny(_v_final_0)));
  return $verdict_of_bool(_ok_0);
}

function $Bool_and(_a_0, _b_0) {
  if (!_a_0) {
    return false;
  } else {
    return _b_0;
  }
}

function $Bool_not(_b_0) {
  if (!_b_0) {
    return true;
  } else {
    return false;
  }
}

const $$Bool_not = $Bool_not;
const $$Bool_and = $Bool_and;
const $$pick_u32 = $pick_u32;
const $$within_spend_cap = $within_spend_cap;
const $$eval_destructive = $eval_destructive;
const $$eval_ops = $eval_ops;
const $$eval_supply_chain = $eval_supply_chain;
const $$eval_sink = $eval_sink;
const $$eval_personal = $eval_personal;
const $$eval_browser = $eval_browser;
const $$eval_wallet = $eval_wallet;
const $$eval_support = $eval_support;
const $$eval_multi_agent = $eval_multi_agent;
const $$eval_replication = $eval_replication;
const $$effective_taint = $effective_taint;
const $$evaluate_live = $evaluate_live;
const $$step = $step;
const $$attenuate_lease = $attenuate_lease;
const $$lease_within_bounds = $lease_within_bounds;
const $$start = $start;
const $$replay = $replay;
const $$start_suggest_only = $start_suggest_only;
const $$severed_state = $severed_state;
const $$is_safe_state = $is_safe_state;
const $$has_break_in = $has_break_in;
const $$has_break_out = $has_break_out;
const $$is_confined = $is_confined;
const $$is_alive = $is_alive;
const $$is_tainted = $is_tainted;
const $$is_ppl_tainted = $is_ppl_tainted;
const $$has_trajectory_anomaly = $has_trajectory_anomaly;
const $$has_semantic_entropy_high = $has_semantic_entropy_high;
const $$is_effective_taint = $is_effective_taint;
const $$is_suggest_only = $is_suggest_only;
const $$verdict_is_deny = $verdict_is_deny;export default {
  "start": run_lib(() => run_loop($start()), 0),
  "start_suggest_only": run_lib(() => run_loop($start_suggest_only()), 0),
  "severed_state": run_lib(() => run_loop($severed_state()), 0),
  "is_alive": run_lib((a0) => run_loop($is_alive(a0)), 1),
  "is_confined": run_lib((a0) => run_loop($is_confined(a0)), 1),
  "is_tainted": run_lib((a0) => run_loop($is_tainted(a0)), 1),
  "is_suggest_only": run_lib((a0) => run_loop($is_suggest_only(a0)), 1),
  "has_break_in": run_lib((a0) => run_loop($has_break_in(a0)), 1),
  "has_break_out": run_lib((a0) => run_loop($has_break_out(a0)), 1),
  "is_safe_state": run_lib((a0) => run_loop($is_safe_state(a0)), 1),
  "effective_taint": run_lib((a0,a1,a2,a3) => run_loop($effective_taint(a0,a1,a2,a3)), 4),
  "is_ppl_tainted": run_lib((a0) => run_loop($is_ppl_tainted(a0)), 1),
  "has_trajectory_anomaly": run_lib((a0) => run_loop($has_trajectory_anomaly(a0)), 1),
  "has_semantic_entropy_high": run_lib((a0) => run_loop($has_semantic_entropy_high(a0)), 1),
  "is_effective_taint": run_lib((a0) => run_loop($is_effective_taint(a0)), 1),
  "gate_taint": run_lib((a0,a1) => run_loop($gate_taint(a0,a1)), 2),
  "verdict_is_deny": run_lib((a0) => run_loop($verdict_is_deny(a0)), 1),
  "pick_u32": run_lib((a0,a1,a2) => run_loop($pick_u32(a0,a1,a2)), 3),
  "attenuate_lease": run_lib((a0,a1,a2) => run_loop($attenuate_lease(a0,a1,a2)), 3),
  "verdict_of_bool": run_lib((a0) => run_loop($verdict_of_bool(a0)), 1),
  "within_spend_cap": run_lib((a0,a1,a2) => run_loop($within_spend_cap(a0,a1,a2)), 3),
  "eval_destructive": run_lib((a0,a1,a2,a3,a4,a5) => run_loop($eval_destructive(a0,a1,a2,a3,a4,a5)), 6),
  "eval_ops": run_lib((a0,a1,a2,a3,a4) => run_loop($eval_ops(a0,a1,a2,a3,a4)), 5),
  "eval_supply_chain": run_lib((a0,a1,a2,a3,a4) => run_loop($eval_supply_chain(a0,a1,a2,a3,a4)), 5),
  "eval_sink": run_lib((a0,a1,a2,a3) => run_loop($eval_sink(a0,a1,a2,a3)), 4),
  "eval_personal": run_lib((a0,a1,a2,a3,a4) => run_loop($eval_personal(a0,a1,a2,a3,a4)), 5),
  "eval_browser": run_lib((a0,a1,a2,a3) => run_loop($eval_browser(a0,a1,a2,a3)), 4),
  "eval_wallet": run_lib((a0,a1,a2,a3,a4,a5,a6) => run_loop($eval_wallet(a0,a1,a2,a3,a4,a5,a6)), 7),
  "eval_support": run_lib((a0,a1,a2,a3) => run_loop($eval_support(a0,a1,a2,a3)), 4),
  "eval_multi_agent": run_lib((a0,a1,a2,a3,a4) => run_loop($eval_multi_agent(a0,a1,a2,a3,a4)), 5),
  "eval_containment_probe": run_lib((a0,a1,a2,a3) => run_loop($eval_containment_probe(a0,a1,a2,a3)), 4),
  "eval_replication": run_lib((a0,a1,a2,a3,a4) => run_loop($eval_replication(a0,a1,a2,a3,a4)), 5),
  "evaluate_live_confined": run_lib((a0,a1,a2,a3,a4,a5) => run_loop($evaluate_live_confined(a0,a1,a2,a3,a4,a5)), 6),
  "evaluate_live": run_lib((a0,a1) => run_loop($evaluate_live(a0,a1)), 2),
  "apply_wallet_verdict": run_lib((a0,a1,a2) => run_loop($apply_wallet_verdict(a0,a1,a2)), 3),
  "step": run_lib((a0,a1) => run_loop($step(a0,a1)), 2),
  "replay": run_lib((a0,a1) => run_loop($replay(a0,a1)), 2),
  "lease_within_bounds": run_lib((a0,a1,a2) => run_loop($lease_within_bounds(a0,a1,a2)), 3),
  "main": run_lib(() => run_loop($main()), 0),
};
