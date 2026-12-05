from api.models import Account


def get_account(request, account_id):
    """Return the account matching account_id."""
    return Account.objects.get(id=account_id)
