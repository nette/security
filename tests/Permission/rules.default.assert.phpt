<?php declare(strict_types=1);

/**
 * Test: Nette\Security\Permission Ensures that the default rule obeys its assertion.
 */

use Nette\Security\{Permission, Principal, Vote};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


function falseAssertion()
{
	return false;
}


// a denial on a condition that is not met does not allow what was denied
$acl = new Permission;
$acl->deny(null, null, null, 'falseAssertion');
Assert::false($acl->isAllowed(null, null, 'somePrivilege'));

// but keeps allowed what was allowed
$acl = new Permission;
$acl->allow();
$acl->deny(null, null, null, 'falseAssertion');
Assert::true($acl->isAllowed(null, null, 'somePrivilege'));
$acl->deny(null, null, null, 'falseAssertion');
Assert::true($acl->isAllowed(null, null, 'somePrivilege'));
$acl->deny(null, null, null, fn() => true);
Assert::false($acl->isAllowed(null, null, 'somePrivilege'));

// unless the permission is removed, the denial itself stays
$acl = new Permission;
$acl->allow();
$acl->deny(null, null, null, function () use (&$met) { return $met; });
$acl->removeAllow();
Assert::false($acl->isAllowed(null, null, 'somePrivilege'));
$guest = new Principal(null);
Assert::same(Vote::Abstain, $acl->vote($guest, null, 'somePrivilege'));
$met = true;
Assert::same(Vote::Forbid, $acl->vote($guest, null, 'somePrivilege'));

// a permission on a condition that is not met allows nothing
$acl = new Permission;
$acl->allow(null, null, null, 'falseAssertion');
Assert::false($acl->isAllowed(null, null, 'somePrivilege'));
$acl->deny(null, null, null, 'falseAssertion');
Assert::false($acl->isAllowed(null, null, 'somePrivilege'));
