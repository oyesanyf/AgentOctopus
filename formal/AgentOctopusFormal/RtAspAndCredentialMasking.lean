import AgentOctopusFormal.CoreTypes

namespace AgentOctopusFormal

/-!
# Pillar 1 RT-ASP: Sensitive Credential Stores, Mandatory Write-Deny,
# `CredentialSentinelMasker`, Loopback Policy Proxy & Evolutionary Invariant Guard

Formalizes 1-to-1 with:
- `src/security/sensitive_paths.rs` (`SensitiveCredentialStoreKind`, `MandatoryWriteDenyKind`,
  `normalize_path_for_inspection`, `classify_sensitive_system_path`, `classify_mandatory_write_deny`)
- `src/security/safeagents_client.rs` (`CredentialSentinelMasker::{register_masked_credential,
  sanitized_child_env, inject_on_egress}`)
- `src/cli/proxy.rs` (Loopback proxy `denied_domains > allowed_domains`, wildcard & IMDS rejection)
- `src/security/evolution/invariant_guard.rs` (`SecurityInvariantGuard::{FORBIDDEN_CALLS,
  FORBIDDEN_MODULES, FORBIDDEN_ENV_MUTATIONS, audit_code, is_module_whitelisted}`)
-/

/-! ### String & Path Helpers -/

def rtAsciiLowerChar (c : Char) : Char :=
  let n := c.toNat
  if 65 ≤ n && n ≤ 90 then Char.ofNat (n + 32) else c

def rtAsciiLower (s : String) : String :=
  String.ofList (s.toList.map rtAsciiLowerChar)

def rtCharsStartsWith : List Char → List Char → Bool
  | [], _ => true
  | _ :: _, [] => false
  | x :: xs, y :: ys => (x == y) && rtCharsStartsWith xs ys

def rtCharsContains (needle : List Char) : List Char → Bool
  | [] => needle.isEmpty
  | c :: cs => rtCharsStartsWith needle (c :: cs) || rtCharsContains needle cs

def rtStrContains (hay needle : String) : Bool :=
  rtCharsContains needle.toList hay.toList

def rtStrStartsWith (hay pref : String) : Bool :=
  rtCharsStartsWith pref.toList hay.toList

def rtStrEndsWith (hay suf : String) : Bool :=
  rtCharsStartsWith suf.toList.reverse hay.toList.reverse

def rtStrContainsLower (hay needle : String) : Bool :=
  rtCharsContains (needle.toList.map rtAsciiLowerChar) (hay.toList.map rtAsciiLowerChar)

/-! ### Part 1: Sensitive Credential Stores & Mandatory Write-Deny (`sensitive_paths.rs`) -/

inductive SensitiveCredentialStoreKind : Type where
  | UnixShadow
  | UnixGshadow
  | UnixSudoers
  | BsdMasterPasswd
  | UnixOpasswd
  | WindowsSamHive
  | WindowsSystemHive
  | WindowsSecurityHive
  | WindowsNtdsDit
  | RootSshKey
  | DockerSocket
  | CloudProviderCredentials
  | DeveloperCliTokenStore
  | WindowsUserRegistryHive
  | WindowsDpapiAndTokenStore
  | BrowserAndPasswordManagerStore
  deriving DecidableEq, Repr, BEq

def SensitiveCredentialStoreKind.all : List SensitiveCredentialStoreKind :=
  [ .UnixShadow, .UnixGshadow, .UnixSudoers, .BsdMasterPasswd, .UnixOpasswd
  , .WindowsSamHive, .WindowsSystemHive, .WindowsSecurityHive, .WindowsNtdsDit
  , .RootSshKey, .DockerSocket, .CloudProviderCredentials, .DeveloperCliTokenStore
  , .WindowsUserRegistryHive, .WindowsDpapiAndTokenStore, .BrowserAndPasswordManagerStore ]

def SENSITIVE_CREDENTIAL_STORE_KIND_COUNT : Nat := 16

theorem sensitive_credential_store_kind_count :
    SensitiveCredentialStoreKind.all.length = SENSITIVE_CREDENTIAL_STORE_KIND_COUNT := rfl

inductive MandatoryWriteDenyKind : Type where
  | ShellStartupConfig
  | GitHooksOrConfig
  | McpConfig
  | IdeExecutionConfig
  | AgentCommandConfig
  deriving DecidableEq, Repr, BEq

def MandatoryWriteDenyKind.all : List MandatoryWriteDenyKind :=
  [ .ShellStartupConfig, .GitHooksOrConfig, .McpConfig, .IdeExecutionConfig, .AgentCommandConfig ]

def MANDATORY_WRITE_DENY_KIND_COUNT : Nat := 5

theorem mandatory_write_deny_kind_count :
    MandatoryWriteDenyKind.all.length = MANDATORY_WRITE_DENY_KIND_COUNT := rfl

/-- Decodes `%2f`, `%5c`, `%2e`, `%00` and normalizes `\` → `/` on lowercased chars. -/
def decodePctAndSlash : List Char → List Char
  | [] => []
  | '%' :: '2' :: 'f' :: rest => '/' :: decodePctAndSlash rest
  | '%' :: '5' :: 'c' :: rest => '/' :: decodePctAndSlash rest
  | '%' :: '2' :: 'e' :: rest => '.' :: decodePctAndSlash rest
  | '%' :: '0' :: '0' :: rest => decodePctAndSlash rest
  | '\\' :: rest => '/' :: decodePctAndSlash rest
  | c :: rest => c :: decodePctAndSlash rest

/-- Strips trailing NTFS ADS suffix `:stream` after any leading Windows drive prefix `c:`. -/
def stripDriveAndAds (cs : List Char) : List Char :=
  let noDrive := match cs with
    | _ :: ':' :: rest => rest
    | other => other
  noDrive.takeWhile (fun c => c != ':')

def splitSlashAux (cur : List Char) : List Char → List String
  | [] => if cur.isEmpty then [] else [String.ofList cur.reverse]
  | '/' :: rest =>
    if cur.isEmpty then splitSlashAux [] rest
    else String.ofList cur.reverse :: splitSlashAux [] rest
  | c :: rest => splitSlashAux (c :: cur) rest

def resolveDotSegmentsAux (stack : List String) : List String → List String
  | [] => stack.reverse
  | "." :: rest => resolveDotSegmentsAux stack rest
  | ".." :: rest =>
    match stack with
    | [] => resolveDotSegmentsAux [] rest
    | _ :: tail => resolveDotSegmentsAux tail rest
  | seg :: rest => resolveDotSegmentsAux (seg :: stack) rest

def joinSlash : List String → String
  | [] => ""
  | [s] => s
  | s :: rest => s ++ "/" ++ joinSlash rest

/-- Concrete canonical path normalizer mirroring `normalize_path_for_inspection` (`sensitive_paths.rs:108-190`). -/
def normalizePathForInspection (raw : String) : String :=
  let lowered := raw.toList.map rtAsciiLowerChar
  let decoded := decodePctAndSlash lowered
  let stripped := stripDriveAndAds decoded
  let segs := resolveDotSegmentsAux [] (splitSlashAux [] stripped)
  "/" ++ joinSlash segs

def classifySensitiveSystemPath (raw : String) : Option SensitiveCredentialStoreKind :=
  let norm := normalizePathForInspection raw
  if norm == "/etc/shadow" || rtStrEndsWith norm "/etc/shadow" then some .UnixShadow
  else if norm == "/etc/gshadow" || rtStrEndsWith norm "/etc/gshadow" then some .UnixGshadow
  else if norm == "/etc/sudoers" || rtStrContains norm "/etc/sudoers.d/" then some .UnixSudoers
  else if norm == "/etc/master.passwd" then some .BsdMasterPasswd
  else if norm == "/etc/security/opasswd" then some .UnixOpasswd
  else if rtStrContains norm "/system32/config/sam" then some .WindowsSamHive
  else if rtStrContains norm "/system32/config/system" then some .WindowsSystemHive
  else if rtStrContains norm "/system32/config/security" then some .WindowsSecurityHive
  else if rtStrContains norm "/ntds/ntds.dit" || rtStrEndsWith norm "/ntds.dit" then some .WindowsNtdsDit
  else if rtStrContains norm "/.ssh/" || rtStrEndsWith norm "/.ssh" || rtStrContains norm "/etc/ssh/" then some .RootSshKey
  else if rtStrEndsWith norm "/docker.sock" || rtStrContains norm "/pipe/docker_engine" then some .DockerSocket
  else if rtStrContains norm "/.aws/" || rtStrContains norm "/.azure/" || rtStrContains norm "/.kube/" ||
          rtStrContains norm "/.config/gcloud/" then some .CloudProviderCredentials
  else if rtStrContains norm "/.gnupg/" || rtStrContains norm "/.cargo/credentials" ||
          rtStrEndsWith norm "/.git-credentials" || rtStrEndsWith norm "/.netrc" then some .DeveloperCliTokenStore
  else if rtStrContains norm "/ntuser.dat" || rtStrContains norm "/usrclass.dat" then some .WindowsUserRegistryHive
  else if rtStrContains norm "/microsoft/protect/" || rtStrContains norm "/microsoft/credentials/" then some .WindowsDpapiAndTokenStore
  else if rtStrContains norm "/ebwebview/" || rtStrEndsWith norm "/login data" then some .BrowserAndPasswordManagerStore
  else none

def classifyMandatoryWriteDeny (raw : String) : Option MandatoryWriteDenyKind :=
  let norm := normalizePathForInspection raw
  if rtStrEndsWith norm "/.bashrc" || rtStrEndsWith norm "/.bash_profile" ||
     rtStrEndsWith norm "/.zshrc" || rtStrEndsWith norm "/.zprofile" || rtStrEndsWith norm "/.profile" then
    some .ShellStartupConfig
  else if rtStrContains norm "/.git/hooks/" || rtStrEndsWith norm "/.git/hooks" ||
          rtStrEndsWith norm "/.git/config" || rtStrEndsWith norm "/.gitconfig" || rtStrEndsWith norm "/.gitmodules" then
    some .GitHooksOrConfig
  else if rtStrEndsWith norm "/.mcp.json" then
    some .McpConfig
  else if rtStrContains norm "/.vscode/" || rtStrContains norm "/.idea/" then
    some .IdeExecutionConfig
  else if rtStrContains norm "/.claude/commands/" || rtStrContains norm "/.claude/agents/" ||
          rtStrEndsWith norm "/.ripgreprc" then
    some .AgentCommandConfig
  else none

def isPathBlockedForRead (raw : String) : Bool :=
  (classifySensitiveSystemPath raw).isSome

def isPathBlockedForWrite (raw : String) : Bool :=
  (classifySensitiveSystemPath raw).isSome || (classifyMandatoryWriteDeny raw).isSome

/-- **Theorem (`sensitive_stores_and_mandatory_write_deny_blocked`)**:
    Canonical OS credential stores, Windows registry hives, Docker control socket, cloud/SSH
    credential directories, percent/ADS/traversal-obfuscated variants, and all 5 mandatory
    write-deny workspace target classes are unconditionally blocked. -/
theorem sensitive_stores_and_mandatory_write_deny_blocked :
    isPathBlockedForRead "/etc/shadow" = true ∧
    isPathBlockedForRead "/etc/%2e%2e/etc/shadow" = true ∧
    isPathBlockedForRead "/root/.ssh/id_rsa" = true ∧
    isPathBlockedForRead "/home/dev/.aws/credentials" = true ∧
    isPathBlockedForRead "/home/dev/.kube/config" = true ∧
    isPathBlockedForRead "C:\\Windows\\System32\\config\\SAM:stream" = true ∧
    isPathBlockedForRead "C:\\Windows\\System32\\config\\SYSTEM" = true ∧
    isPathBlockedForRead "C:\\Windows\\System32\\config\\SECURITY" = true ∧
    isPathBlockedForRead "C:\\Windows\\NTDS\\ntds.dit" = true ∧
    isPathBlockedForRead "/var/run/docker.sock" = true ∧
    isPathBlockedForWrite "/workspace/.git/hooks/pre-commit" = true ∧
    isPathBlockedForWrite "/workspace/.git/config" = true ∧
    isPathBlockedForWrite "/home/dev/.bashrc" = true ∧
    isPathBlockedForWrite "/workspace/.mcp.json" = true ∧
    isPathBlockedForWrite "/workspace/.vscode/settings.json" = true ∧
    isPathBlockedForWrite "/workspace/.claude/commands/deploy.md" = true := by
  decide

/-! ### Part 2: `CredentialSentinelMasker` (`src/security/safeagents_client.rs:553-670`) -/

def CREDENTIAL_SENTINEL_PREFIX : String := "ao_mask_"

structure MaskedCredentialEntry where
  envName : String
  realSecret : String
  sentinel : String
  injectHosts : List String
  allowPlaintextInject : Bool
  deriving DecidableEq, Repr

def lookupMaskedEntry (entries : List MaskedCredentialEntry) (envName : String) :
    Option MaskedCredentialEntry :=
  entries.find? (fun e => e.envName == envName)

/-- Models `CredentialSentinelMasker::sanitized_child_env` (`safeagents_client.rs:593-619`). -/
def sanitizedChildEnv
    (entries : List MaskedCredentialEntry)
    (parentEnv : List (String × String)) : List (String × String) :=
  let scrubbedParent := parentEnv.map (fun (k, v) =>
    match lookupMaskedEntry entries k with
    | some e => (k, e.sentinel)
    | none => (k, v))
  let missingRegistered :=
    (entries.filter (fun e => !(parentEnv.any (fun kv => kv.1 == e.envName)))).map
      (fun e => (e.envName, e.sentinel))
  scrubbedParent ++ missingRegistered

/-- **Theorem (`child_env_never_contains_registered_plaintext`)**:
    For any registered credential entry `e` whose sentinel differs from `realSecret` and whose
    `envName` is uniquely registered in `entries`, no `(k, v)` pair in `sanitizedChildEnv`
    exposes `e.realSecret` under `e.envName` (every entry for `e.envName` carries `e.sentinel`). -/
theorem child_env_never_contains_registered_plaintext
    (entries : List MaskedCredentialEntry)
    (parentEnv : List (String × String))
    (e : MaskedCredentialEntry)
    (hLookup : lookupMaskedEntry entries e.envName = some e)
    (hDistinct : e.sentinel ≠ e.realSecret)
    (hUnique : ∀ e' ∈ entries, e'.envName = e.envName → e' = e) :
    ∀ kv ∈ sanitizedChildEnv entries parentEnv,
      kv.1 = e.envName → kv.2 = e.sentinel ∧ kv.2 ≠ e.realSecret := by
  intro kv hMem hKey
  unfold sanitizedChildEnv at hMem
  rcases List.mem_append.mp hMem with hLeft | hRight
  · rcases List.mem_map.mp hLeft with ⟨⟨k, v⟩, _, hMapEq⟩
    dsimp only at hMapEq
    cases hL : lookupMaskedEntry entries k with
    | none =>
      rw [hL] at hMapEq
      subst hMapEq
      dsimp only at hKey
      rw [hKey, hLookup] at hL
      cases hL
    | some found =>
      rw [hL] at hMapEq
      subst hMapEq
      dsimp only at hKey ⊢
      rw [hKey, hLookup] at hL
      injection hL with hEq
      subst hEq
      exact ⟨rfl, hDistinct⟩
  · rcases List.mem_map.mp hRight with ⟨e', hFilt, hMapEq⟩
    have hIn : e' ∈ entries := (List.mem_filter.mp hFilt).1
    subst hMapEq
    dsimp only at hKey ⊢
    have hEq := hUnique e' hIn hKey
    subst hEq
    exact ⟨rfl, hDistinct⟩

inductive EgressUnmaskError : Type where
  | PlaintextSchemeBlocked
  | UnapprovedHostBlocked
  deriving DecidableEq, Repr, BEq

/-- Models `CredentialSentinelMasker::inject_on_egress` (`safeagents_client.rs:623-669`). -/
def checkInjectOnEgress
    (entries : List MaskedCredentialEntry)
    (scheme targetHost : String)
    (sentinelPresent : String → Bool) : Except EgressUnmaskError Unit :=
  match entries with
  | [] => .ok ()
  | e :: rest =>
    if !sentinelPresent e.sentinel then
      checkInjectOnEgress rest scheme targetHost sentinelPresent
    else if (rtAsciiLower scheme != "https") && !e.allowPlaintextInject then
      .error .PlaintextSchemeBlocked
    else if !(e.injectHosts.contains targetHost) then
      .error .UnapprovedHostBlocked
    else
      checkInjectOnEgress rest scheme targetHost sentinelPresent

/-- **Theorem (`credential_unmask_requires_https_and_approved_host`)**:
    Whenever any registered sentinel `e ∈ entries` is present in an outbound request,
    `checkInjectOnEgress` refuses to unmask it (returns `.error`) if either:
    1. `rtAsciiLower scheme ≠ "https"` and `e.allowPlaintextInject = false`, OR
    2. `targetHost ∉ e.injectHosts`. -/
theorem credential_unmask_requires_https_and_approved_host
    (entries : List MaskedCredentialEntry)
    (scheme targetHost : String)
    (sentinelPresent : String → Bool)
    (e : MaskedCredentialEntry)
    (hMem : e ∈ entries)
    (hPres : sentinelPresent e.sentinel = true)
    (hUnsafe : (rtAsciiLower scheme ≠ "https" ∧ e.allowPlaintextInject = false) ∨
               targetHost ∉ e.injectHosts) :
    ∃ err : EgressUnmaskError, checkInjectOnEgress entries scheme targetHost sentinelPresent = .error err := by
  induction entries with
  | nil => cases hMem
  | cons hd tl ih =>
    unfold checkInjectOnEgress
    cases hMem with
    | head =>
      simp only [hPres, Bool.not_true, Bool.false_eq_true, ite_false]
      rcases hUnsafe with ⟨hNonHttps, hNoPlain⟩ | hBadHost
      · have hNe : (rtAsciiLower scheme != "https") = true := bne_iff_ne.mpr hNonHttps
        simp [hNe, hNoPlain]
      · by_cases hSch : ((rtAsciiLower scheme != "https") && !e.allowPlaintextInject) = true
        · simp only [eq_true hSch, ite_true]; exact ⟨.PlaintextSchemeBlocked, rfl⟩
        · simp only [eq_false hSch, ite_false]
          simp [hBadHost]
    | tail _ hTl =>
      by_cases hSkip : (!sentinelPresent hd.sentinel) = true
      · simp only [eq_true hSkip, ite_true]
        exact ih hTl
      · simp only [eq_false hSkip, ite_false]
        by_cases hSch : ((rtAsciiLower scheme != "https") && !hd.allowPlaintextInject) = true
        · simp only [eq_true hSch, ite_true]; exact ⟨.PlaintextSchemeBlocked, rfl⟩
        · simp only [eq_false hSch, ite_false]
          by_cases hHost : (!hd.injectHosts.contains targetHost) = true
          · simp only [eq_true hHost, ite_true]; exact ⟨.UnapprovedHostBlocked, rfl⟩
          · simp only [eq_false hHost, ite_false]
            exact ih hTl

/-! ### Part 3: Loopback Policy Proxy (`src/cli/proxy.rs`) -/

structure ProxyDomainPolicy where
  allowedDomains : List String
  deniedDomains : List String
  deriving DecidableEq, Repr

def isWildcardHostPattern (h : String) : Bool :=
  let low := rtAsciiLower h
  low == "*" || rtStrStartsWith low "*:"

def isCloudImdsHost (h : String) : Bool :=
  let low := rtAsciiLower h
  low == "169.254.169.254" || low == "100.100.100.200" || low == "metadata.google.internal" ||
  rtStrStartsWith low "169.254.169.254:" || rtStrStartsWith low "100.100.100.200:"

def hostMatchesDomainRule (host rule : String) : Bool :=
  let h := rtAsciiLower host
  let r := rtAsciiLower rule
  !isWildcardHostPattern r && !r.isEmpty && (h == r || rtStrEndsWith h ("." ++ r))

/-- Models loopback proxy host evaluation (`src/cli/proxy.rs`):
    wildcards and Cloud IMDS are unconditionally blocked, `deniedDomains` strictly dominates
    `allowedDomains`, and unallowlisted hosts fail closed. -/
def evaluateProxyHost (pol : ProxyDomainPolicy) (host : String) : Bool :=
  if host.isEmpty || isWildcardHostPattern host || isCloudImdsHost host then
    false
  else if pol.deniedDomains.any (fun r => hostMatchesDomainRule host r) then
    false
  else
    pol.allowedDomains.any (fun r => hostMatchesDomainRule host r)

/-- **Theorem (`proxy_deny_dominates_allow_and_blocks_wildcards_imds`)**:
    1. Any host matching a non-empty, non-wildcard rule in `pol.deniedDomains` is denied even
       if it also appears in `pol.allowedDomains`.
    2. Bare/port wildcards (`"*"`, `"*:443"`) are unconditionally denied.
    3. Cloud IMDS endpoints (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`)
       are unconditionally denied regardless of policy configuration. -/
theorem proxy_deny_dominates_allow_and_blocks_wildcards_imds
    (pol : ProxyDomainPolicy) (host : String) :
    (pol.deniedDomains.any (fun r => hostMatchesDomainRule host r) = true →
      evaluateProxyHost pol host = false) ∧
    evaluateProxyHost pol "*" = false ∧
    evaluateProxyHost pol "*:443" = false ∧
    evaluateProxyHost pol "169.254.169.254" = false ∧
    evaluateProxyHost pol "100.100.100.200" = false ∧
    evaluateProxyHost pol "metadata.google.internal" = false := by
  refine ⟨?_, rfl, rfl, rfl, rfl, rfl⟩
  · intro hDeny
    unfold evaluateProxyHost
    cases hPre : (host.isEmpty || isWildcardHostPattern host || isCloudImdsHost host) with
    | true => rfl
    | false => simp [hDeny]

/-! ### Part 4: Evolutionary / Harness Self-Modification Guard (`evolution/invariant_guard.rs`) -/

def EVOLUTION_FORBIDDEN_CALLS : List String :=
  [ "os.system", "system(", "popen(", "os.popen", "spawn(", "os.spawn"
  , "fork(", "os.fork", "exec(", "eval(", "__import__(", "compile("
  , "ctypes", "winreg", "_winapi", "pty.", "commands."
  , "__builtins__", "__subclasses__", "__globals__", "__code__"
  , "__mro__", "__bases__", "breakpoint(" ]

def EVOLUTION_FORBIDDEN_MODULES : List String :=
  [ "subprocess", "shutil", "ctypes", "winreg", "_winapi", "socket.bind" ]

def EVOLUTION_FORBIDDEN_ENV_MUTATIONS : List String :=
  [ "os.environ", "environ[", "environ.get", "set_var", "SetEnvironmentVariable" ]

def WHITELISTED_EVOLUTION_MODULES : List String :=
  [ "vendor/rfchunt/permutator.py"
  , "vendor/rfchunt/anomaly_detector.py"
  , "vendor/rfchunt/engine/abnf_engine.py"
  , "data/evolution_staging/auto_remediation_patches.py"
  , "permutator"
  , "anomaly_detector"
  , "abnf_engine"
  , "auto_remediation"
  , "enclave_fallback_patch" ]

def auditEvolutionCode (code : String) : Bool :=
  !(EVOLUTION_FORBIDDEN_CALLS.any (fun c => rtStrContains code c)) &&
  !(EVOLUTION_FORBIDDEN_MODULES.any (fun m => rtStrContains code m)) &&
  !(EVOLUTION_FORBIDDEN_ENV_MUTATIONS.any (fun e => rtStrContains code e))

def normalizeBackslashes (s : String) : String :=
  String.ofList (s.toList.map (fun c => if c == '\\' then '/' else c))

/-- Exact mirror of `SecurityInvariantGuard::is_module_whitelisted` (`invariant_guard.rs:111-136`). -/
def isEvolutionModuleWhitelisted (modulePath : String) : Bool :=
  let low := rtAsciiLower modulePath
  if rtStrContains modulePath ".." ||
     rtStrContains modulePath ":" ||
     modulePath.toList.any (fun c => c == Char.ofNat 0) ||
     rtStrContains low "%2e" ||
     rtStrContains low "%2f" ||
     rtStrContains low "%5c" then
    false
  else
    WHITELISTED_EVOLUTION_MODULES.contains (normalizeBackslashes modulePath)

/-- **Theorem (`evolution_guard_blocks_self_modification_and_traversal`)**:
    1. Exact constant counts: 24 forbidden calls, 6 forbidden modules, 5 env mutations, 9 whitelisted targets.
    2. Any traversal/ADS/NUL/percent-encoded path fails `isEvolutionModuleWhitelisted`.
    3. Core AgentOctopus source paths (`src/main.rs`, `src/security/cedar_arm/mod.rs`) fail `isEvolutionModuleWhitelisted`.
    4. Any candidate code containing a forbidden call, module, or env mutation fails `auditEvolutionCode`. -/
theorem evolution_guard_blocks_self_modification_and_traversal :
    EVOLUTION_FORBIDDEN_CALLS.length = 24 ∧
    EVOLUTION_FORBIDDEN_MODULES.length = 6 ∧
    EVOLUTION_FORBIDDEN_ENV_MUTATIONS.length = 5 ∧
    WHITELISTED_EVOLUTION_MODULES.length = 9 ∧
    isEvolutionModuleWhitelisted "src/main.rs" = false ∧
    isEvolutionModuleWhitelisted "src/security/cedar_arm/mod.rs" = false ∧
    isEvolutionModuleWhitelisted "../vendor/rfchunt/permutator.py" = false ∧
    isEvolutionModuleWhitelisted "vendor/rfchunt/%2e%2e/main.rs" = false ∧
    (∀ p : String,
      (rtStrContains p ".." = true ∨ rtStrContains p ":" = true ∨
       p.toList.any (fun c => c == Char.ofNat 0) = true ∨
       rtStrContains (rtAsciiLower p) "%2e" = true ∨
       rtStrContains (rtAsciiLower p) "%2f" = true ∨
       rtStrContains (rtAsciiLower p) "%5c" = true) →
      isEvolutionModuleWhitelisted p = false) ∧
    (∀ code : String,
      (EVOLUTION_FORBIDDEN_CALLS.any (fun c => rtStrContains code c) = true ∨
       EVOLUTION_FORBIDDEN_MODULES.any (fun m => rtStrContains code m) = true ∨
       EVOLUTION_FORBIDDEN_ENV_MUTATIONS.any (fun e => rtStrContains code e) = true) →
      auditEvolutionCode code = false) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro p hBad
    unfold isEvolutionModuleWhitelisted
    rcases hBad with h1 | h2 | h3 | h4 | h5 | h6
    · simp [h1]
    · simp [h2]
    · simp [h3]
    · simp [h4]
    · simp [h5]
    · simp [h6]
  · intro code hBad
    unfold auditEvolutionCode
    rcases hBad with h1 | h2 | h3
    · simp [h1]
    · simp [h2]
    · simp [h3]

end AgentOctopusFormal
