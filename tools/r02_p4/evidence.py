"""Report shape only; cannot grant authorization."""
def preparation_record(case_id):
    return {"case_id":case_id,"execution":"NOT_RUN",
            "observed":None,"result":"PENDING",
            "target_access":False,"functional_approval":False}

def validation_start():
    raise RuntimeError("ENVIRONMENT_NOT_VERIFIED: validation disabled")
