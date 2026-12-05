"""Comparison of recorded synthetic observations only. Unvalidated; no runner."""
def subset(expected, actual, path="$"):
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return [path+":TYPE_MISMATCH"]
        differences=[]
        for key,value in expected.items():
            if key not in actual:
                differences.append(path+"."+key+":MISSING")
            else:
                differences.extend(subset(value,actual[key],path+"."+key))
        return differences
    if isinstance(expected,list):
        if type(actual) not in (list,tuple) or len(expected)!=len(actual):
            return [path+":SEQUENCE_MISMATCH"]
        differences=[]
        for i,(e,a) in enumerate(zip(expected,actual)):
            differences.extend(subset(e,a,path+"["+str(i)+"]"))
        return differences
    return [] if type(expected) is type(actual) and expected==actual else [path+":VALUE_MISMATCH"]

def project(case_id, observed):
    if case_id=="INT-001":
        result=dict(observed)
        result["pe_format"]=observed["pe"]["format"]
        result["section_count"]=observed["pe"]["section_count"]
        regions=observed["table_regions"]
        ids=sorted(int(k) for k in regions)
        result["table_ids"]=ids
        result["row_counts"]=[regions[i]["count"] if i in regions else regions[str(i)]["count"] for i in ids]
        return result
    return observed

def compare(oracle, observation):
    case_id=oracle["id"]
    def record(status, differences):
        return {"case_id":case_id,"comparison":status,"differences":differences,
                "functional_approval":False}
    if observation is None or observation.get("outcome")=="NOT_RUN":
        return record("NOT_RUN",[])
    if observation.get("case_id")!=case_id:
        return record("ERROR",["CASE_ID_MISMATCH"])
    outcome=observation.get("outcome")
    if outcome not in ("ACCEPT","REJECT"):
        return record("ERROR",["UNEXPECTED_OBSERVATION_OUTCOME"])
    if outcome!=oracle["outcome"]:
        return record("FAIL",["OUTCOME_MISMATCH"])
    expected=oracle["expected"]
    if outcome=="REJECT":
        if not isinstance(expected.get("reason"),str) or not expected["reason"]:
            return record("ERROR",["INVALID_REJECTION_ORACLE"])
        differences=subset(expected["reason"],observation.get("reason"),"$.reason")
    else:
        try:
            actual=project(case_id,observation["observed"])
        except (KeyError,TypeError,ValueError,AttributeError):
            return record("ERROR",["OBSERVATION_PROJECTION_FAILED"])
        differences=subset(expected,actual)
    return record("FAIL" if differences else "MATCH",differences)
