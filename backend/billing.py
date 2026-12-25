"""
billing.py — Stripe Integration Module
Handles Checkout, Customer Portal, and Webhooks for the Financial Engine.
"""
from __future__ import annotations

import json
import logging
from typing import Any

import stripe
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import settings
from models import Tenant

logger = logging.getLogger("billing")

# Set the stripe key
stripe.api_key = settings.stripe_secret_key

# Hardcoded Stripe Price IDs for the plans
# In a real environment, these would be in the .env file.
STRIPE_PRICES = {
    "starter": "price_starter_mock",
    "pro": "price_pro_mock",
    "enterprise": "price_enterprise_mock",
}

def create_checkout_session(tenant: Tenant, plan_key: str, domain: str, customer_email: str | None = None) -> str:
    """Creates a Stripe Checkout Session for upgrading a tenant's plan."""
    price_id = STRIPE_PRICES.get(plan_key)
    if not price_id:
        raise ValueError(f"Invalid plan key: {plan_key}")

    # If using the mock key, return a mock URL
    if settings.stripe_secret_key == "sk_test_mock":
        return f"{domain}/dashboard.html?mock_checkout=success"

    # Real Stripe API Call
    kwargs: dict[str, Any] = {
        "payment_method_types": ["card"],
        "line_items": [{"price": price_id, "quantity": 1}],
        "mode": "subscription",
        "success_url": f"{domain}/dashboard.html?checkout=success",
        "cancel_url": f"{domain}/dashboard.html?checkout=canceled",
        "client_reference_id": tenant.id,
    }
    
    if tenant.stripe_customer_id:
        kwargs["customer"] = tenant.stripe_customer_id
    else:
        kwargs["customer_email"] = customer_email

    session = stripe.checkout.Session.create(**kwargs)
    return session.url


def create_portal_session(tenant: Tenant, domain: str) -> str:
    """Creates a Stripe Customer Portal Session for managing subscriptions."""
    if settings.stripe_secret_key == "sk_test_mock":
        return f"{domain}/dashboard.html?mock_portal=true"

    if not tenant.stripe_customer_id:
        raise ValueError("Tenant does not have an active Stripe customer ID.")

    session = stripe.billing_portal.Session.create(
        customer=tenant.stripe_customer_id,
        return_url=f"{domain}/dashboard.html"
    )
    return session.url


async def process_stripe_webhook(payload: bytes, sig_header: str, db: AsyncSession) -> dict:
    """Securely parses and processes a Stripe webhook event."""
    # If mock, skip signature verification
    if settings.stripe_secret_key == "sk_test_mock":
        event = json.loads(payload)
    else:
        try:
            event = stripe.Webhook.construct_event(
                payload, sig_header, settings.stripe_webhook_secret
            )
        except ValueError as e:
            raise ValueError("Invalid payload") from e
        except stripe.error.SignatureVerificationError as e:
            raise ValueError("Invalid signature") from e

    event_type = event.get("type")
    data_obj = event.get("data", {}).get("object", {})

    logger.info(f"💳 Webhook received: {event_type}")

    if event_type == "checkout.session.completed":
        # New subscription created
        tenant_id = data_obj.get("client_reference_id")
        customer_id = data_obj.get("customer")
        sub_id = data_obj.get("subscription")
        
        if tenant_id:
            tenant = await db.get(Tenant, tenant_id)
            if tenant:
                tenant.stripe_customer_id = customer_id
                tenant.stripe_subscription_id = sub_id
                # Usually you'd map the price_id back to a plan string here
                # We'll just assume they bought 'pro' in the demo
                tenant.plan = "pro" 
                tenant.billing_status = "active"
                await db.commit()
                logger.info(f"✅ Tenant {tenant_id} upgraded to PRO.")

    elif event_type in ["customer.subscription.updated", "customer.subscription.deleted"]:
        sub_id = data_obj.get("id")
        status = data_obj.get("status")  # active, past_due, canceled, etc.
        
        # Find tenant by sub_id
        q = select(Tenant).where(Tenant.stripe_subscription_id == sub_id)
        result = await db.execute(q)
        tenant = result.scalar_one_or_none()
        
        if tenant:
            tenant.billing_status = status
            if status in ["canceled", "unpaid"]:
                tenant.plan = "starter" # Downgrade to free tier
                logger.info(f"⚠️ Tenant {tenant.id} downgraded to starter (status: {status}).")
            await db.commit()

    return {"status": "success"}
