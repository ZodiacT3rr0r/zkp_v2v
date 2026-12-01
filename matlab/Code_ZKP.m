% ═══════════════════════════════════════════════════════════════════════════
% Code_ZKP.m — Privacy-Preserving V2V Energy Sharing Simulation
% ═══════════════════════════════════════════════════════════════════════════
%
% Executes the Shurrab et al. (IEEE TITS, 2022) V2V energy sharing workflow
% with Pedersen/Sigma commitments, profit-margin proofs, Groth16 preference
% ordering, linked energy sufficiency proofs, ZkpSum conservation, and
% SQLite hash-chain/Merkle audit verification.
%
% Requires the Shurrab et al. MATLAB framework (`galeshapley.m`, `ProposedApproach.m`,
% and the `.xlsx` datasets) in `v2v_framework_dir` (default: sibling `../../V2V_Energy_Sharing_Framework`).
% ═══════════════════════════════════════════════════════════════════════════

clear; clc;
matlab_dir = fileparts(mfilename('fullpath'));
v2v_framework_dir = fullfile(fileparts(fileparts(matlab_dir)), 'V2V_Energy_Sharing_Framework');
if ~isfolder(v2v_framework_dir)
    error('V2V_Energy_Sharing_Framework directory not found at: %s', v2v_framework_dir);
end
addpath(matlab_dir);
addpath(v2v_framework_dir);

%% Stage 1: Audit ledger initialization
zkp_interface('init_round', true);
wit_dir = fullfile(tempdir, 'zkp_v2v_witnesses');
if ~exist(wit_dir, 'dir'), mkdir(wit_dir); end

%% Simulation parameters (Shurrab et al., IEEE TITS 2022)
Po = 8;               % Grid cost (c/kWh)
Efficiency = 0.95;    % Charging efficiency eta
T_V = 1000;           % Provider time valuation (c/h)
T_V2 = 1000;          % Consumer time valuation (c/h)
Charging_rate = 40;   % Level-2 charging rate (kWh/h)
Replacement_Cost = 150;
Deg_Coeff = 0.0027;
ProfitMargin = 30;    % Minimum provider profit margin (cents)

NumOfConsumers = 10;  % Run 1: 10 consumers, 10 providers, 25 PLs
NumOfProviders = 10;
NumOfPLs = 25;

% Load EV population and car model datasets
Population = xlsread(fullfile(v2v_framework_dir, 'Population1 (100 EV).xlsx'));
[PopSize, ~] = size(Population);
Car_Model = xlsread(fullfile(v2v_framework_dir, 'Car Model.xlsx'));
Pick = xlsread(fullfile(v2v_framework_dir, 'Pick1 (100 EV).xlsx'));

% Initialize 25 uniform parking lots on 20km x 20km grid
PL = zeros(NumOfPLs, 3);
for i = 1:NumOfPLs, PL(i, 1) = i; end
count = 1;
for k = 2:4:18
    for l = 2:4:18
        PL(count, 2) = k * 1000;
        PL(count, 3) = l * 1000;
        count = count + 1;
    end
end

%% Load Consumers
Consumers = zeros(NumOfConsumers, 11);
k = 1;
for i = 1:PopSize
    for j = 1:NumOfConsumers
        if Population(i, 1) == Pick(j, 1)
            Consumers(k, 1:5) = Population(i, 1:5);
            Consumers(k, 6) = Population(i, 7); % Req SoC %
            Consumers(k, 7) = Population(i, 8); % Current SoC %
            k = k + 1;
        end
    end
end
Max_range = zeros(NumOfConsumers, 1);
for i = 1:NumOfConsumers
    Consumers(i, 8) = Car_Model(Consumers(i, 5), 2);               % Battery capacity (kWh)
    Consumers(i, 9) = Car_Model(Consumers(i, 5), 3);               % Consumption rate (kWh/km)
    Consumers(i, 10) = Consumers(i, 6) * Consumers(i, 8) / 100;    % Required charge (kWh)
    Consumers(i, 11) = Consumers(i, 7) * Consumers(i, 8) / 100;    % Current charge (kWh)
    Max_range(i, 1) = Consumers(i, 11) / Consumers(i, 9);
end

%% Stage 2: Consumers commit locally and coordinator verifies (req + soc <= cap)
ConsumerPkgs = cell(NumOfConsumers, 1);
ConsumerWitFiles = cell(NumOfConsumers, 1);
for i = 1:NumOfConsumers
    ConsumerWitFiles{i} = fullfile(wit_dir, sprintf('consumer_%d_wit.json', Consumers(i, 1)));
    ConsumerPkgs{i} = zkp_interface('commit_consumer', ...
        Consumers(i, 1), Consumers(i, 10), Consumers(i, 11), Consumers(i, 8), ConsumerWitFiles{i});
    if ~zkp_interface('verify', 'consumer', ConsumerPkgs{i})
        error('Stage 2: Consumer %d failed commitment verification', Consumers(i, 1));
    end
end
fprintf('[ZKP] Stage 2: %d/%d consumers verified\n', NumOfConsumers, NumOfConsumers);

%% Load Providers (column 8 stores provider available energy in kWh)
Providers = zeros(NumOfProviders, 8);
k = 1;
for i = 1:PopSize
    for j = 51:(NumOfProviders + 50)
        if Population(i, 1) == Pick(j, 1)
            Providers(k, 1:6) = Population(i, 1:6);
            Providers(k, 7) = Car_Model(Providers(k, 5), 3);               % Consumption rate
            % Available energy (kWh): max(cap, 80) models baseline supply; use cap * 0.5 for a 50% capacity cap
            Providers(k, 8) = max(Car_Model(Providers(k, 5), 2), 80.0);    % Available energy (kWh)
            k = k + 1;
        end
    end
end

%% Stage 3: Providers commit locally and coordinator verifies price >= Po
ProviderPkgs = cell(NumOfProviders, 1);
ProviderWitFiles = cell(NumOfProviders, 1);
for k = 1:NumOfProviders
    ProviderWitFiles{k} = fullfile(wit_dir, sprintf('provider_%d_wit.json', Providers(k, 1)));
    ProviderPkgs{k} = zkp_interface('commit_provider', ...
        Providers(k, 1), Providers(k, 8), Providers(k, 6), Po, ProviderWitFiles{k});
    if ~zkp_interface('verify', 'provider', ProviderPkgs{k}, 'min_price', Po)
        error('Stage 3: Provider %d failed floor verification', Providers(k, 1));
    end
end
fprintf('[ZKP] Stage 3: %d/%d providers verified against Po=%d\n', ...
    NumOfProviders, NumOfProviders, Po);

%% Compute Utility, Price, and Profit Matrices
DistanceC_PL = zeros(NumOfConsumers, NumOfPLs);
Travel_Time_C_PL = zeros(NumOfConsumers, NumOfPLs);
DistanceP_PL = zeros(NumOfProviders, NumOfPLs);
Travel_Time_P_PL = zeros(NumOfProviders, NumOfPLs);

for i = 1:NumOfConsumers
    for j = 1:NumOfPLs
        DistanceC_PL(i, j) = (abs(Consumers(i, 2) - PL(j, 2)) + abs(Consumers(i, 3) - PL(j, 3))) / 1000;
        Travel_Time_C_PL(i, j) = DistanceC_PL(i, j) / Consumers(i, 4);
    end
end
for k = 1:NumOfProviders
    for j = 1:NumOfPLs
        DistanceP_PL(k, j) = (abs(Providers(k, 2) - PL(j, 2)) + abs(Providers(k, 3) - PL(j, 3))) / 1000;
        Travel_Time_P_PL(k, j) = DistanceP_PL(k, j) / Providers(k, 4);
    end
end

%% Stage 4: Verify ProfitMargin >= 30 cents per unique (provider k, consumer i) pair via ZKP
% Profit_P = (price_k - Po/Efficiency) * req_i is identical across reachable PLs.
ProfitEligible = false(NumOfProviders, NumOfConsumers);
profit_verified_count = 0;
for k = 1:NumOfProviders
    for i = 1:NumOfConsumers
        raw_profit = (Providers(k, 6) - Po / Efficiency) * Consumers(i, 10);
        [above_margin, prof_pf] = zkp_interface('prove_profit', ...
            Providers(k, 1), Consumers(i, 1), raw_profit, ProfitMargin, 0);
        if above_margin && zkp_interface('verify', 'profit', prof_pf, 'margin', ProfitMargin)
            ProfitEligible(k, i) = true;
            profit_verified_count = profit_verified_count + 1;
        end
    end
end
fprintf('[ZKP] Stage 4: %d eligible (P, C) pairs verified\n', profit_verified_count);

Utility_C(1:NumOfConsumers) = {zeros(NumOfPLs, NumOfProviders)};
Price(1:NumOfConsumers) = {zeros(NumOfPLs, NumOfProviders)};
Profit_P(1:NumOfProviders) = {zeros(NumOfPLs, NumOfConsumers)};

for i = 1:NumOfConsumers
    Charging_Time = Consumers(i, 10) / (Efficiency * Charging_rate);
    Battery_Cost = Replacement_Cost * Deg_Coeff * Consumers(i, 10);
    for j = 1:NumOfPLs
        if DistanceC_PL(i, j) <= Max_range(i, 1)
            Travel_Cost_C = Po * Consumers(i, 9) * DistanceC_PL(i, j);
            for k = 1:NumOfProviders
                Req_Price = Providers(k, 6) * Consumers(i, 10);
                if Travel_Time_P_PL(k, j) > Travel_Time_C_PL(i, j)
                    wait = Travel_Time_P_PL(k, j) - Travel_Time_C_PL(i, j);
                    X3_C = (Travel_Time_C_PL(i, j) + wait + Charging_Time) * T_V2;
                    X3_P = (Travel_Time_P_PL(k, j) + Charging_Time) * T_V;
                else
                    wait = Travel_Time_C_PL(i, j) - Travel_Time_P_PL(k, j);
                    X3_C = (Travel_Time_C_PL(i, j) + Charging_Time) * T_V2;
                    X3_P = (Travel_Time_P_PL(k, j) + wait + Charging_Time) * T_V;
                end
                Travel_Cost_P = Providers(k, 6) * Providers(k, 7) * DistanceP_PL(k, j);
                X4 = Travel_Cost_P + Battery_Cost;
                Utility_C{i}(j, k) = Travel_Cost_C + Req_Price + X3_C + X3_P + X4;
                Price{i}(j, k) = Req_Price + X3_P + X4;
                raw_profit = Price{i}(j, k) - (Po * Consumers(i, 10) / Efficiency) - X3_P - X4;
                if ProfitEligible(k, i)
                    Profit_P{k}(j, i) = raw_profit;
                else
                    Profit_P{k}(j, i) = 0;
                end
            end
        end
    end
end

Original_Consumer_Utility(1:NumOfPLs) = {zeros(NumOfConsumers, NumOfProviders)};
Original_Price(1:NumOfPLs) = {zeros(NumOfConsumers, NumOfProviders)};
Original_Provider_Utility(1:NumOfPLs) = {zeros(NumOfProviders, NumOfConsumers)};
for i = 1:NumOfConsumers
    for j = 1:NumOfPLs
        Original_Consumer_Utility{j}(i, :) = Utility_C{i}(j, :);
        Original_Price{j}(i, :) = Price{i}(j, :);
    end
end
for k = 1:NumOfProviders
    for j = 1:NumOfPLs
        Original_Provider_Utility{j}(k, :) = Profit_P{k}(j, :);
    end
end

%% Run BOTH Plaintext ProposedApproach and ZKP-Verified ProposedApproach_ZKP
[ResPlain, ~, ~] = ProposedApproach(NumOfConsumers, NumOfProviders, NumOfPLs, ...
    Original_Consumer_Utility, Original_Provider_Utility, Original_Price);

[ResZKP, C_SatZKP, P_SatZKP, zkp_stats] = ProposedApproach_ZKP( ...
    NumOfConsumers, NumOfProviders, NumOfPLs, ...
    Original_Consumer_Utility, Original_Provider_Utility, Original_Price, ...
    Consumers, Providers, false);

assert(isequal(ResPlain(:, 2), ResZKP(:, 2)) && isequal(ResPlain(:, 4), ResZKP(:, 4)), ...
    'Mismatch between plaintext ProposedApproach and ProposedApproach_ZKP!');
fprintf('[ZKP] Exact 100%% matching equivalence verified! (Pref lists=%d, Tie-breaks=%d)\n', ...
    zkp_stats.pref_lists_verified, zkp_stats.tiebreak_proofs_verified);

%% Stage 5: Cross-Stage Homomorphically Linked Energy Sufficiency Proofs
% ResZKP(i, 2) is the 1-based provider index k (1..NumOfProviders).
matched_req_wh = [];
for i = 1:NumOfConsumers
    k = ResZKP(i, 2);
    if k > 0
        matched_pid = Providers(k, 1);
        matched_cid = Consumers(i, 1);
        [sufficient, suff_pf] = zkp_interface('prove_sufficiency', ...
            matched_pid, matched_cid, Providers(k, 8), Consumers(i, 10), ...
            ProviderWitFiles{k}, ConsumerWitFiles{i});
        if ~sufficient || ~zkp_interface('verify', 'sufficiency', suff_pf, ...
                'cm_avail', ProviderPkgs{k}.cm_avail, 'cm_req', ConsumerPkgs{i}.cm_req)
            warning('Stage 5: Match P%d -> C%d failed linked sufficiency check', ...
                matched_pid, matched_cid);
        else
            matched_req_wh(end + 1) = round(Consumers(i, 10) * 1000); %#ok<SAGROW>
        end
    end
end
fprintf('[ZKP] Stage 5: %d matched pairs verified with linked sufficiency\n', ...
    numel(matched_req_wh));

%% Stage 6: Round Energy Conservation (ZkpSum), Merkle Root & Hash-Chain Audit
if ~isempty(matched_req_wh)
    [sum_ok, sum_pf] = zkp_interface('prove_sum', 'coordinator', matched_req_wh);
    assert(sum_ok && zkp_interface('verify', 'sum', sum_pf), 'Stage 6: ZkpSum verification failed');
    fprintf('[ZKP] Stage 6: ZkpSum verified (%.2f kWh total round energy)\n', sum(matched_req_wh) / 1000);
end

assert(zkp_interface('verify_ledger'), 'Stage 6: Audit ledger hash chain invalid');
mroot = zkp_interface('merkle_root');
fprintf('[ZKP] Stage 6: Ledger chain VALID | Merkle Root: %s\n', mroot);
zkp_interface('audit_round');

