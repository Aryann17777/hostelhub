import unittest
import json
import jwt
import datetime
from unittest.mock import patch, MagicMock

# Inject test environment
import sys
sys.path.insert(0, './functions')
import main

class HostelHubApiTestCase(unittest.TestCase):
    def setUp(self):
        main.app.config["TESTING"] = True
        self.client = main.app.test_client()
        
        # In-memory mock database
        self.mock_db = {
            "users": {},
            "rooms": {},
            "complaints": {},
            "leaves": {},
            "curfew_extensions": {},
            "notices": {},
            "mess_menu": {},
            "mess_rsvp": {},
            "mess_feedback": {},
            "mess_pantry": {},
            "mess_waste": {},
            "special_diets": {},
            "visitors": {},
            "parcels": {},
            "billing": {},
            "caution_deposits": {},
            "assets": {},
            "amenity_bookings": {},
            "asset_audits": {},
            "gate_logs": {},
            "blacklisted_tokens": {},
            "blacklisted_visitors": {},
            "gate_shifts": {},
            "system_settings": {}
        }
        
        # Set up mock helpers
        def mock_get_doc(collection, doc_id):
            doc = self.mock_db.setdefault(collection, {}).get(str(doc_id))
            return {**doc, "id": str(doc_id)} if doc else None
            
        def mock_get_docs(collection, filters=None):
            docs = []
            for d_id, doc in self.mock_db.setdefault(collection, {}).items():
                match = True
                if filters:
                    for k, v in filters.items():
                        if doc.get(k) != v:
                            match = False
                            break
                if match:
                    docs.append({**doc, "id": str(d_id)})
            return docs
            
        def mock_create_doc(collection, data, doc_id=None):
            self.mock_db.setdefault(collection, {})
            if not doc_id:
                doc_id = f"mock_{len(self.mock_db[collection]) + 1}"
            self.mock_db[collection][str(doc_id)] = data
            return str(doc_id)
            
        def mock_update_doc(collection, doc_id, data):
            self.mock_db.setdefault(collection, {})
            if str(doc_id) in self.mock_db[collection]:
                self.mock_db[collection][str(doc_id)].update(data)
                
        def mock_delete_doc(collection, doc_id):
            self.mock_db.setdefault(collection, {})
            self.mock_db[collection].pop(str(doc_id), None)
            
        # Apply patches
        self.get_doc_patcher = patch('main.get_doc', side_effect=mock_get_doc)
        self.get_docs_patcher = patch('main.get_docs', side_effect=mock_get_docs)
        self.create_doc_patcher = patch('main.create_doc', side_effect=mock_create_doc)
        self.update_doc_patcher = patch('main.update_doc', side_effect=mock_update_doc)
        self.delete_doc_patcher = patch('main.delete_doc', side_effect=mock_delete_doc)
        
        self.mock_get_doc = self.get_doc_patcher.start()
        self.mock_get_docs = self.get_docs_patcher.start()
        self.mock_create_doc = self.create_doc_patcher.start()
        self.mock_update_doc = self.update_doc_patcher.start()
        self.mock_delete_doc = self.delete_doc_patcher.start()

    def tearDown(self):
        self.get_doc_patcher.stop()
        self.get_docs_patcher.stop()
        self.create_doc_patcher.stop()
        self.update_doc_patcher.stop()
        self.delete_doc_patcher.stop()

    def get_auth_headers(self, token):
        return {"Authorization": f"Bearer {token}"}

    def test_student_register_and_login(self):
        # Register a new student
        resp = self.client.post("/api/auth/register", json={
            "username": "student1",
            "password": "StrongPassword123!",
            "email": "student1@univ.edu",
            "phone": "+15550199",
            "gender": "Male",
            "fullName": "Student One"
        })
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertTrue(data["success"])
        self.assertIn("token", data["data"])
        
        # Try login
        login_resp = self.client.post("/api/auth/login", json={
            "username": "student1",
            "password": "StrongPassword123!"
        })
        self.assertEqual(login_resp.status_code, 200)
        login_data = json.loads(login_resp.data)
        self.assertTrue(login_data["success"])
        self.assertIn("token", login_data["data"])
        
        # Test security headers are present
        self.assertEqual(login_resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(login_resp.headers.get("X-Content-Type-Options"), "nosniff")

    def test_invalid_register(self):
        # Invalid email format
        resp = self.client.post("/api/auth/register", json={
            "username": "student2",
            "password": "StrongPassword123!",
            "email": "invalid_email",
            "phone": "+15550199"
        })
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.data)
        self.assertFalse(data["success"])

        # Weak password
        resp2 = self.client.post("/api/auth/register", json={
            "username": "student2",
            "password": "weak",
            "email": "student2@univ.edu"
        })
        self.assertEqual(resp2.status_code, 400)

    def test_room_lifecycle_and_allocation(self):
        # Seed an admin user
        admin_id = self.mock_create_doc("users", {
            "username": "admin1",
            "role": "Admin",
            "tokenVersion": 0
        })
        admin_token = main.generate_jwt(admin_id, "Admin", "admin1")
        headers = self.get_auth_headers(admin_token)

        # Seed student
        student_id = self.mock_create_doc("users", {
            "username": "student_t",
            "role": "Student",
            "tokenVersion": 0
        })

        # Create room
        room_resp = self.client.post("/api/rooms", json={
            "roomNumber": "101",
            "floor": "1",
            "capacity": 2,
            "status": "Available"
        }, headers=headers)
        self.assertEqual(room_resp.status_code, 200)
        room_data = json.loads(room_resp.data)
        room_id = room_data["data"]["roomId"]

        # Allocate room to student
        alloc_resp = self.client.post(f"/api/rooms/{room_id}/allocate", json={
            "studentId": student_id
        }, headers=headers)
        self.assertEqual(alloc_resp.status_code, 200)

        # Retrieve room details
        detail_resp = self.client.get(f"/api/rooms/{room_id}", headers=headers)
        self.assertEqual(detail_resp.status_code, 200)
        detail_data = json.loads(detail_resp.data)
        self.assertIn(student_id, detail_data["data"]["occupants"])

        # Check vacant beds
        vacant_resp = self.client.get("/api/rooms/vacant-beds", headers=headers)
        self.assertEqual(vacant_resp.status_code, 200)

        # Deallocate room
        dealloc_resp = self.client.post(f"/api/rooms/{room_id}/deallocate", json={
            "studentId": student_id
        }, headers=headers)
        self.assertEqual(dealloc_resp.status_code, 200)

    def test_complaints_flow(self):
        student_id = self.mock_create_doc("users", {
            "username": "student_c",
            "role": "Student",
            "tokenVersion": 0
        })
        student_token = main.generate_jwt(student_id, "Student", "student_c")
        headers = self.get_auth_headers(student_token)

        # Register complaint
        c_resp = self.client.post("/api/complaints", json={
            "title": "Broken light",
            "description": "The bulb in room 101 is not working.",
            "category": "Electrical"
        }, headers=headers)
        self.assertEqual(c_resp.status_code, 200)
        c_data = json.loads(c_resp.data)
        c_id = c_data["data"]["complaintId"]

        # Add comment
        comment_resp = self.client.post(f"/api/complaints/{c_id}/add-comment", json={
            "commentText": "Still waiting for help"
        }, headers=headers)
        self.assertEqual(comment_resp.status_code, 200)

        # Get complaint details
        detail_resp = self.client.get(f"/api/complaints/{c_id}", headers=headers)
        detail_data = json.loads(detail_resp.data)
        self.assertEqual(len(detail_data["data"]["comments"]), 1)

    def test_overnight_leave_and_curfew_extension(self):
        student_id = self.mock_create_doc("users", {
            "username": "student_l",
            "role": "Student",
            "tokenVersion": 0
        })
        student_token = main.generate_jwt(student_id, "Student", "student_l")
        headers = self.get_auth_headers(student_token)

        # Apply overnight leave
        leave_resp = self.client.post("/api/leaves", json={
            "startDate": "2026-08-01",
            "endDate": "2026-08-05",
            "reason": "Family gathering",
            "emergencyContact": "+15558888",
            "travelType": "Bus"
        }, headers=headers)
        self.assertEqual(leave_resp.status_code, 200)

        # Apply curfew extension
        curfew_resp = self.client.post("/api/leaves/curfew-extension/apply", json={
            "extensionReason": "Late night library research",
            "targetDate": "2026-08-02",
            "requestedReturnTime": "23:30"
        }, headers=headers)
        self.assertEqual(curfew_resp.status_code, 200)

    def test_mess_rsvp_and_feedback(self):
        student_id = self.mock_create_doc("users", {
            "username": "student_m",
            "role": "Student",
            "tokenVersion": 0
        })
        student_token = main.generate_jwt(student_id, "Student", "student_m")
        headers = self.get_auth_headers(student_token)

        # RSVP opt out
        rsvp_resp = self.client.post("/api/mess/rsvp", json={
            "date": "2026-08-10",
            "mealType": "Lunch",
            "isAttending": False,
            "optOutReason": "Going home"
        }, headers=headers)
        self.assertEqual(rsvp_resp.status_code, 200)

        # Submit feedback
        fb_resp = self.client.post("/api/mess/feedback", json={
            "date": "2026-08-09",
            "mealType": "Dinner",
            "rating1To5": 4,
            "reviewNotes": "Tasty chicken curry"
        }, headers=headers)
        self.assertEqual(fb_resp.status_code, 200)

    def test_billing_and_payment(self):
        admin_id = self.mock_create_doc("users", {
            "username": "admin_b",
            "role": "Admin",
            "tokenVersion": 0
        })
        admin_token = main.generate_jwt(admin_id, "Admin", "admin_b")
        admin_headers = self.get_auth_headers(admin_token)

        student_id = self.mock_create_doc("users", {
            "username": "student_b",
            "role": "Student",
            "tokenVersion": 0
        })
        student_token = main.generate_jwt(student_id, "Student", "student_b")
        student_headers = self.get_auth_headers(student_token)

        # Create rent bill
        bill_resp = self.client.post("/api/billing", json={
            "studentId": student_id,
            "billType": "Rent",
            "amount": 2500.0,
            "dueDate": "2026-08-25",
            "billingCycle": "2026-08"
        }, headers=admin_headers)
        self.assertEqual(bill_resp.status_code, 200)
        bill_id = json.loads(bill_resp.data)["data"]["billId"]

        # Pay bill
        pay_resp = self.client.post(f"/api/billing/{bill_id}/process-payment", json={
            "transactionReferenceCode": "TXN_MOCK_1",
            "paymentMethod": "UPI",
            "paidAmount": 2500.0
        }, headers=student_headers)
        self.assertEqual(pay_resp.status_code, 200)

        # Check disputed invoices
        disp_list_resp = self.client.get("/api/billing/disputed-invoices", headers=admin_headers)
        self.assertEqual(disp_list_resp.status_code, 200)

    def test_visitor_pass_liability(self):
        student_id = self.mock_create_doc("users", {
            "username": "student_v",
            "role": "Student",
            "tokenVersion": 0
        })
        student_token = main.generate_jwt(student_id, "Student", "student_v")
        headers = self.get_auth_headers(student_token)

        # Request visitor pass
        v_resp = self.client.post("/api/visitors", json={
            "visitorName": "John Doe",
            "relationToStudent": "Father",
            "visitDate": "2026-08-15",
            "reason": "Delivery",
            "estimatedDurationHours": 2
        }, headers=headers)
        self.assertEqual(v_resp.status_code, 200)
        pass_id = json.loads(v_resp.data)["data"]["passId"]

        # Sign digital liability
        sign_resp = self.client.post(f"/api/visitors/{pass_id}/sign-digital-liability", json={
            "signatureBase64": "MOCK_SIGNATURE_DATA"
        }, headers=headers)
        self.assertEqual(sign_resp.status_code, 200)

    def test_emergency_lockdown(self):
        admin_id = self.mock_create_doc("users", {
            "username": "admin_g",
            "role": "Admin",
            "tokenVersion": 0
        })
        admin_token = main.generate_jwt(admin_id, "Admin", "admin_g")
        admin_headers = self.get_auth_headers(admin_token)

        # Enable lockdown
        lockdown_resp = self.client.post("/api/gate/emergency-lockdown", json={
            "isLockdownEnabled": True,
            "justificationMessageNotes": "Heavy storm hazard alert"
        }, headers=admin_headers)
        self.assertEqual(lockdown_resp.status_code, 200)

        # Check lockdown status
        status_resp = self.client.get("/api/gate/lockdown-status")
        self.assertEqual(status_resp.status_code, 200)
        self.assertTrue(json.loads(status_resp.data)["data"]["isLockdownEnabled"])

if __name__ == '__main__':
    unittest.main()
