% ═══════════════════════════════════════════════════════════════════════════
% zkp_interface.m — MATLAB <-> Rust ZKP Bridge for V2V Energy Sharing
% ═══════════════════════════════════════════════════════════════════════════
%
% Wraps the `zkp_cli` Rust binary so MATLAB simulations can generate and
% verify Pedersen/Sigma proofs, Groth16 comparison and preference-order
% proofs, and SQLite audit ledger records.
%
% REQUIREMENTS:
%   1. Rust CLI binary:   ../target/release/zkp_cli
%   2. Circuit artifacts: ../circuits/build/comparison.{r1cs,wasm,zkey}
%
% ACTIONS:
%   zkp_interface('init_round' [, reset_db])
%   zkp_interface('commit_consumer', cid, req, soc, cap [, witness_path])
%   zkp_interface('commit_provider', pid, avail, price, Po [, witness_path])
%   zkp_interface('prove_profit', pid, cid, profit, margin [, pl_id])
%   zkp_interface('prove_comparison', pid, cid, u_a, u_b [, non_strict, pl_id, round_id, role])
%   zkp_interface('prove_preference_order', round_id, pl_id, role, actor_id, ascending, cand_ids, utilities)
%   zkp_interface('prove_sufficiency', pid, cid, avail, req [, prov_wit, cons_wit])
%   zkp_interface('prove_sum', actor, values_vec)
%   zkp_interface('verify', proof_type, proof_struct [, options...])
%   zkp_interface('verify_ledger')
%   zkp_interface('merkle_root')
%   zkp_interface('audit_round')
% ═══════════════════════════════════════════════════════════════════════════

function varargout = zkp_interface(action, varargin)
    switch action
        case 'init_round'
            varargout{1} = zkp_init_round(varargin{:});
        case 'commit_consumer'
            varargout{1} = zkp_commit_consumer(varargin{:});
        case 'commit_provider'
            varargout{1} = zkp_commit_provider(varargin{:});
        case 'prove_profit'
            [varargout{1}, varargout{2}] = zkp_prove_profit(varargin{:});
        case 'prove_sufficiency'
            [varargout{1}, varargout{2}] = zkp_prove_sufficiency(varargin{:});
        case 'prove_comparison'
            [varargout{1}, varargout{2}] = zkp_prove_comparison(varargin{:});
        case 'prove_preference_order'
            [varargout{1}, varargout{2}] = zkp_prove_preference_order(varargin{:});
        case 'prove_sum'
            [varargout{1}, varargout{2}] = zkp_prove_sum(varargin{:});
        case 'verify'
            varargout{1} = zkp_verify(varargin{:});
        case 'verify_ledger'
            varargout{1} = zkp_verify_ledger(varargin{:});
        case 'merkle_root'
            varargout{1} = zkp_merkle_root(varargin{:});
        case 'audit_round'
            varargout{1} = zkp_audit_round(varargin{:});
        otherwise
            error('zkp_interface: unknown action "%s"', action);
    end
end

% ─── Configuration ────────────────────────────────────────────────────────

function repo_dir = get_repo_dir()
    % Resolves to the zkp_v2v repository root (parent of matlab/).
    matlab_dir = fileparts(mfilename('fullpath'));
    repo_dir = fileparts(matlab_dir);
end

function cli = get_cli_path()
    repo = get_repo_dir();
    cli = fullfile(repo, 'target', 'release', 'zkp_cli');
    if ~isfile(cli)
        cli = fullfile(repo, 'target', 'debug', 'zkp_cli');
    end
    if ~isfile(cli)
        error('zkp_interface: zkp_cli binary not found. Run: cargo build --release');
    end
end

function db = get_db_path()
    db = fullfile(get_repo_dir(), 'zkp_audit.db');
end

function cdir = get_circuit_dir()
    cdir = fullfile(get_repo_dir(), 'circuits', 'build');
end

% ═══════════════════════════════════════════════════════════════════════════
% Audit Initialization
% ═══════════════════════════════════════════════════════════════════════════

function status = zkp_init_round(reset_db)
    if nargin < 1
        reset_db = false;
    end
    db = get_db_path();
    if reset_db && isfile(db)
        delete(db);
    end
    fprintf('[ZKP] Audit ledger ready at: %s\n', db);
    status = true;
end

% ═══════════════════════════════════════════════════════════════════════════
% Consumer Commitment (req >= 0, soc >= 0, req + soc <= cap)
% ═══════════════════════════════════════════════════════════════════════════

function result = zkp_commit_consumer(cid, req_kwh, soc_kwh, cap_kwh, witness_out)
    cli = get_cli_path();
    db  = get_db_path();
    wit_flag = '';
    if nargin >= 5 && ~isempty(witness_out)
        wit_flag = sprintf(' --witness-out "%s"', witness_out);
    end
    cmd = sprintf('"%s" --db "%s" commit-consumer --cid %d --req %.6f --soc %.6f --cap %.6f%s', ...
                  cli, db, round(cid), req_kwh, soc_kwh, cap_kwh, wit_flag);
    [status, output] = system(cmd);
    if status ~= 0
        warning('zkp_commit_consumer failed for cid=%d: %s', cid, output);
        result = struct();
        return;
    end
    result = jsondecode(output);
end

% ═══════════════════════════════════════════════════════════════════════════
% Provider Commitment (avail >= 0, price >= Po)
% ═══════════════════════════════════════════════════════════════════════════

function result = zkp_commit_provider(pid, avail_kwh, price_cents, min_price_cents, witness_out)
    cli = get_cli_path();
    db  = get_db_path();
    wit_flag = '';
    if nargin >= 5 && ~isempty(witness_out)
        wit_flag = sprintf(' --witness-out "%s"', witness_out);
    end
    cmd = sprintf('"%s" --db "%s" commit-provider --pid %d --avail %.6f --price %.6f --min-price %.6f%s', ...
                  cli, db, round(pid), avail_kwh, price_cents, min_price_cents, wit_flag);
    [status, output] = system(cmd);
    if status ~= 0
        warning('zkp_commit_provider failed for pid=%d: %s', pid, output);
        result = struct();
        return;
    end
    result = jsondecode(output);
end

% ═══════════════════════════════════════════════════════════════════════════
% Profit Margin Proof (Profit >= ProfitMargin)
% ═══════════════════════════════════════════════════════════════════════════

function [above_margin, proof] = zkp_prove_profit(pid, cid, profit_cents, margin_cents, pl_id)
    if nargin < 5
        pl_id = 0;
    end
    cli = get_cli_path();
    db  = get_db_path();
    cmd = sprintf('"%s" --db "%s" prove-profit --pid %d --cid %d --pl-id %d --profit %.6f --margin %.6f', ...
                  cli, db, round(pid), round(cid), round(pl_id), profit_cents, margin_cents);
    [status, output] = system(cmd);
    if status ~= 0
        above_margin = false;
        proof = struct();
        return;
    end
    above_margin = true;
    proof = jsondecode(output);
end

% ═══════════════════════════════════════════════════════════════════════════
% Energy Sufficiency Proof (standalone or cross-stage linked)
% ═══════════════════════════════════════════════════════════════════════════

function [sufficient, proof] = zkp_prove_sufficiency(pid, cid, avail_kwh, req_kwh, prov_wit, cons_wit)
    cli = get_cli_path();
    db  = get_db_path();
    link_flags = '';
    if nargin >= 6 && ~isempty(prov_wit) && ~isempty(cons_wit)
        link_flags = sprintf(' --provider-witness "%s" --consumer-witness "%s"', prov_wit, cons_wit);
    end
    cmd = sprintf('"%s" --db "%s" prove-sufficiency --pid %d --cid %d --avail %.6f --req %.6f%s', ...
                  cli, db, round(pid), round(cid), avail_kwh, req_kwh, link_flags);
    [status, output] = system(cmd);
    if status ~= 0
        sufficient = false;
        proof = struct();
        return;
    end
    sufficient = true;
    proof = jsondecode(output);
end

% ═══════════════════════════════════════════════════════════════════════════
% Groth16 zkSNARK — Committed Pairwise & Preference-List Proofs
% ═══════════════════════════════════════════════════════════════════════════

function [ok, proof] = zkp_prove_comparison(pid, cid, utility_a, utility_b, non_strict, pl_id, round_id, role)
    if nargin < 5, non_strict = false; end
    if nargin < 6, pl_id = 1; end
    if nargin < 7, round_id = 1; end
    if nargin < 8, role = 'provider'; end

    cli = get_cli_path();
    db  = get_db_path();
    cdir = get_circuit_dir();
    ns_flag = '';
    if non_strict
        ns_flag = ' --non-strict';
    end
    cmd = sprintf('"%s" --db "%s" prove-comparison --pid %d --cid %d --round-id %d --pl-id %d --role "%s" --utility-a %d --utility-b %d%s --circuit-dir "%s"', ...
                  cli, db, round(pid), round(cid), round(round_id), round(pl_id), role, ...
                  round(utility_a), round(utility_b), ns_flag, cdir);
    [status, output] = system(cmd);
    if status ~= 0
        ok = false;
        proof = struct();
        return;
    end
    ok = true;
    proof = jsondecode(output);
end

function [ok, proof] = zkp_prove_preference_order(round_id, pl_id, role, actor_id, ascending, cand_ids, utilities)
    % Prove an entire sorted preference list via parallel Groth16 (PreferenceListProof).
    cli = get_cli_path();
    db  = get_db_path();
    cdir = get_circuit_dir();

    n = numel(cand_ids);
    pairs = cell(1, n);
    for idx = 1:n
        pairs{idx} = sprintf('%d:%d', round(cand_ids(idx)), round(utilities(idx)));
    end
    cand_csv = strjoin(pairs, ',');
    asc_flag = '';
    if ascending
        asc_flag = ' --ascending';
    end

    cmd = sprintf('"%s" --db "%s" prove-preference-order --round-id %d --pl-id %d --role "%s" --actor-id %d%s --candidates "%s" --circuit-dir "%s"', ...
                  cli, db, round(round_id), round(pl_id), role, round(actor_id), asc_flag, cand_csv, cdir);
    [status, output] = system(cmd);
    if status ~= 0
        ok = false;
        proof = struct();
        return;
    end
    ok = true;
    proof = jsondecode(output);
end

% ═══════════════════════════════════════════════════════════════════════════
% Round Energy Conservation (ZkpSum) & Audit Ledger Verification
% ═══════════════════════════════════════════════════════════════════════════

function [ok, proof] = zkp_prove_sum(actor, values_vec)
    cli = get_cli_path();
    db  = get_db_path();
    csv = strjoin(arrayfun(@(v) sprintf('%d', round(v)), values_vec, 'UniformOutput', false), ',');
    cmd = sprintf('"%s" --db "%s" prove-sum --actor "%s" --values "%s"', cli, db, actor, csv);
    [status, output] = system(cmd);
    if status ~= 0
        ok = false;
        proof = struct();
        return;
    end
    ok = true;
    proof = jsondecode(output);
end

function valid = zkp_verify(proof_type, proof_struct, varargin)
    % Verify any proof JSON with optional policy/linking parameters:
    %   zkp_interface('verify', 'consumer', pkg)
    %   zkp_interface('verify', 'provider', pkg, 'min_price', Po)
    %   zkp_interface('verify', 'profit', pf, 'margin', ProfitMargin)
    %   zkp_interface('verify', 'sufficiency', pf, 'cm_avail', cm_a, 'cm_req', cm_r)
    %   zkp_interface('verify', 'comparison', pf)
    %   zkp_interface('verify', 'preference', pf)
    %   zkp_interface('verify', 'sum', pf)
    cli = get_cli_path();
    db  = get_db_path();
    cdir = get_circuit_dir();

    extra_flags = '';
    i = 1;
    while i <= numel(varargin)
        key = varargin{i};
        val = varargin{i + 1};
        switch key
            case 'min_price'
                extra_flags = [extra_flags sprintf(' --min-price %.6f', val)]; %#ok<AGROW>
            case 'margin'
                extra_flags = [extra_flags sprintf(' --margin %.6f', val)]; %#ok<AGROW>
            case 'cm_avail'
                extra_flags = [extra_flags sprintf(' --cm-avail "%s"', val)]; %#ok<AGROW>
            case 'cm_req'
                extra_flags = [extra_flags sprintf(' --cm-req "%s"', val)]; %#ok<AGROW>
            otherwise
                error('zkp_verify: unknown option "%s"', key);
        end
        i = i + 2;
    end

    json_str = jsonencode(proof_struct);
    tmp = [tempname '.json'];
    fid = fopen(tmp, 'w');
    fprintf(fid, '%s', json_str);
    fclose(fid);

    cmd = sprintf('"%s" --db "%s" verify --proof-type %s --file "%s" --circuit-dir "%s"%s', ...
                  cli, db, proof_type, tmp, cdir, extra_flags);
    [status, output] = system(cmd);
    if isfile(tmp)
        delete(tmp);
    end

    valid = (status == 0) && contains(output, 'VALID');
end

function intact = zkp_verify_ledger()
    cli = get_cli_path();
    db  = get_db_path();
    cmd = sprintf('"%s" --db "%s" verify-ledger', cli, db);
    [status, output] = system(cmd);
    intact = (status == 0) && contains(output, 'LEDGER_VALID');
end

function root_hex = zkp_merkle_root()
    cli = get_cli_path();
    db  = get_db_path();
    cmd = sprintf('"%s" --db "%s" merkle-root', cli, db);
    [status, output] = system(cmd);
    if status ~= 0
        error('zkp_merkle_root failed: %s', output);
    end
    root_hex = strtrim(output);
end

function entries = zkp_audit_round()
    cli = get_cli_path();
    db  = get_db_path();
    cmd = sprintf('"%s" --db "%s" audit', cli, db);
    [~, output] = system(cmd);
    fprintf('%s', output);
    entries = output;
end
