DEMO_KEY = b"DEMO-ONLY-NOT-A-REAL-KEY-32-BYTE"  # fictional training key
assert len(DEMO_KEY) == 32

RECORDS = {
    "A": {
        "record_id": "REC-1001",
        "customer_ref": "demo_customer_1",
        "order_ref": "ORD-1001",
        "text": "customer=demo_customer_1;order=ORD-1001;amount=0075.00;status=OPEN",
    },
    "B": {
        "record_id": "REC-1002",
        "customer_ref": "demo_customer_2",
        "order_ref": "ORD-1002",
        "text": "customer=demo_customer_2;order=ORD-1002;amount=0120.00;status=OPEN",
    },
}

TAMPER_FROM, TAMPER_TO = "status=OPEN", "status=PAID"
