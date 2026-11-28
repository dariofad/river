from typing import Any

from .common import ScenarioRun, receive_ack, receive_response, send_payload

LABEL = "Falsification"
PORT = 8081
RESULTS = "response"


def build_request(filename: str, manifest: dict[str, Any]) -> dict[str, Any]:
    cycles = manifest["settings"]["cycles"]
    time = range(cycles)
    if filename == "dualACC":
        return {"egoCar.egoCar_Y.d_rel": [value / 1000.0 for value in time]}
    if filename == "Simulink2Code":
        return {
            "Simulink2Code.Simulink2Code_U.x": [value * 0.01 for value in time],
            "Simulink2Code.Simulink2Code_U.y": [value * 0.1 for value in time],
        }
    if filename == "narmamaglev":
        delta = [0.0] * cycles
        for idx in range(0, min(2000, cycles)):
            delta[idx] = 1.45
        for idx in range(2000, min(4000, cycles)):
            delta[idx] = -1.45
        return {"narmamaglev_v1.narmamaglev_v1_U.Ref": delta}
    values = [value / 100000.0 for value in time]
    return {
        "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": values,
        "AbstractFuelControl_M1.AbstractFuelControl_M1_U.EngineSpeed": values,
    }


def run(sock, trajectory: dict[str, Any], run: ScenarioRun, manifest_text: str) -> None:
    send_payload(sock, {"manifest": manifest_text, "trajectory": trajectory})
    run.state = ("running", receive_ack(sock, expected_status="started"))
    response = receive_response(sock, expected_status="completed")
    run.result = response
    run.state = ("complete", str(response.get("message") or "Falsification completed."))
