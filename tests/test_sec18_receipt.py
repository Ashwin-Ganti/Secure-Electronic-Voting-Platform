def test_verify_route_loads_publicly(client):
    """AC1: Test that the verification page loads successfully without a voter session."""
    response = client.get("/voter/verify")
    
    # Must return 200 OK (not 302 Redirect to login)
    assert response.status_code == 200
    assert b"Verify Your Ballot" in response.data
    assert b"cryptographic receipt code" in response.data

def test_verify_invalid_receipt_fails_securely(client):
    """AC2: Test that submitting an invalid receipt fails securely without leaking data."""
    response = client.post("/voter/verify", data={"receipt_code": "invalid_hacked_code_1234567890"})
    
    assert response.status_code == 200
    assert b"Ballot Not Found" in response.data
    assert b"No ballot matches the provided receipt code" in response.data
    assert b"Ballot Verified" not in response.data

def test_verify_empty_receipt_submission(client):
    """AC3: Test that empty submissions are handled gracefully."""
    response = client.post("/voter/verify", data={"receipt_code": "   "})
    
    assert response.status_code == 200
    # Should just render the base page without triggering a search attempt
    assert b"Ballot Not Found" not in response.data
    assert b"Ballot Verified" not in response.data