#!/bin/bash
# Runs every simulation in sequence, with a short pause between each so
# AI-SOC's collectors (if running alongside — see README) have time to
# observe, normalize, and detect each one before the next starts.

set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

SIMULATIONS=(
  simulations/01_port_scan.sh
  simulations/02_arp_spoof_sim.sh
  simulations/03_dns_tunneling_sim.sh
  simulations/04_reverse_shell_sim.sh
  simulations/05_persistence_sim.sh
  simulations/06_privilege_escalation_sim.sh
  simulations/07_credential_attack_sim.sh
  simulations/08_ransomware_behavior_sim.sh
  simulations/09_data_exfiltration_sim.sh
)

echo "Running all ${#SIMULATIONS[@]} AI-SOC attack simulations in sequence."
echo "Every simulation is safe, non-destructive, and self-cleaning — see README.md."
echo ""

passed=0
failed=0
for script in "${SIMULATIONS[@]}"; do
  if bash "$script"; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "!! $script exited non-zero"
  fi
  sleep 2
done

echo ""
echo "================================================================"
echo " $passed/${#SIMULATIONS[@]} simulations completed, $failed failed"
echo " Run ./cleanup.sh to remove any remaining artifacts."
echo "================================================================"

[[ "$failed" -eq 0 ]]
