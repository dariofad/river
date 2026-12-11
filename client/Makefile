m ?= 1
c ?= 1
HOST ?= 127.0.0.1
MODELS_DIR ?= $(abspath ../../sim2cpp)

MONIT = monit
FALS = fals
SIGN = sign
STATE = state
WIDTH = 5

.PHONY: monit fals sign state narma narma-data narma-plots
ONESHELL: monit fals sign state narma narma-data narma-plots
.DEFAULT_GOAL := list

list:
	@echo 'MODELS:'
	@echo '1 --- EgoCar'
	@echo '2 --- Signal Addition'
	@echo '3 --- Abstract Fuel Control'
	@echo '4 --- Uprobe multi test model'
	@echo '5 --- NARMA-L2 Maglev'
	@echo 'LIST OF DEMOS AVAILABLE:'
	@printf "make %$(WIDTH)s %s\t%s\n" "$(MONIT)" "m=1 c=1"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(MONIT)" "m=2 c=2"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(MONIT)" "m=3 c=1"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(MONIT)" "m=4 c=1"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(MONIT)" "m=5 c=1"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(FALS)"  "m=1 c=1"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(FALS)"  "m=2 c=1"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(FALS)"  "m=3 c=2"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(FALS)"  "m=5 c=2"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(SIGN)"  "m=1 c=2"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(SIGN)"  "m=2 c=1"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(SIGN)"  "m=3 c=2"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(SIGN)"  "m=5 c=2"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(STATE)" "m=1 c=3"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(STATE)" "m=2 c=1"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(STATE)" "m=3 c=3"
	@printf "make %$(WIDTH)s %s\t%s\n" "$(STATE)" "m=5 c=3"
	@echo 'NARMA-L2 SHOWCASE: make narma SCENARIO=<baseline|offline|online-signal|attack-nn-bias|attack-actuator|attack-memory|defense-enforce|all>'
	@echo 'NARMA-L2 CSV DATA: make narma-data   (runs simulations on RIVER and exports CSV + PNG)'
	@echo 'NARMA-L2 PLOTS:    make narma-plots  (renders PNG figures offline from CSV without running RIVER)'

clean_cache:
	@ echo "Cleaning the KeyValue cache..."
	@ docker exec redis redis-cli DEL "simulation" "simulation:0" "simulation:0:signals" "simulation:0:status"

monit: clean_cache
	@ chmod +x ../simulator/_utils/list_signals.py
	@ ../simulator/_utils/list_signals.py < ../simulator/demos/m$(m)_c$(c).river.yaml
	@ MODELS_DIR="$(MODELS_DIR)" uv run demo_monit.py $(HOST) $(m) $(c)

fals: clean_cache
	@ MODELS_DIR="$(MODELS_DIR)" uv run demo_fals.py $(HOST) $(m) $(c)

sign: clean_cache
	@ chmod +x ../simulator/_utils/list_signals.py
	@ ../simulator/_utils/list_signals.py < ../simulator/demos/m$(m)_c$(c).river.yaml
	@ MODELS_DIR="$(MODELS_DIR)" uv run demo_sign.py $(HOST) $(m) $(c)

state: clean_cache
	@ chmod +x ../simulator/_utils/list_signals.py
	@ ../simulator/_utils/list_signals.py < ../simulator/demos/m$(m)_c$(c).river.yaml
	@ MODELS_DIR="$(MODELS_DIR)" uv run demo_state.py $(HOST) $(m) $(c)

SCENARIO ?= defense-enforce
PLOT_SCENARIO ?= all
PLOT ?=
narma: clean_cache
	@ MODELS_DIR="$(MODELS_DIR)" uv run demo_narma_showcase.py $(HOST) $(SCENARIO) $(PLOT)

narma-data: clean_cache
	@ MODELS_DIR="$(MODELS_DIR)" uv run demo_narma_showcase.py $(HOST) all --save-csv --plot

narma-plots:
	@ uv run plots/plotnarma.py $(PLOT_SCENARIO)
