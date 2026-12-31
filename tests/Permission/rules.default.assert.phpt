<?php declare(strict_types=1);

/**
 * Test: Nette\Security\Permission Ensures that the default rule obeys its assertion.
 */

use Nette\Security\Permission;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


function falseAssertion()
{
	return false;
}


$acl = new Permission;
Assert::error(
	fn() => $acl->deny(null, null, null, 'falseAssertion'),
	E_USER_DEPRECATED,
	'Denying everything on a condition allows everything to everyone when the condition is not met, nette/security 4.0 will keep it denied. Call allow() first if that is the intention.',
);
Assert::true($acl->isAllowed(null, null, 'somePrivilege'));

// a permission on a condition before it changes nothing
$acl = new Permission;
$acl->allow(null, null, null, 'falseAssertion');
Assert::error(
	fn() => $acl->deny(null, null, null, 'falseAssertion'),
	E_USER_DEPRECATED,
	'Denying everything on a condition allows everything to everyone%a%',
);

// what was allowed without a condition stays so in 4.0 too, nothing to report
$acl = new Permission;
$acl->allow();
$acl->deny(null, null, null, 'falseAssertion');
$acl->deny(null, null, null, 'falseAssertion');
Assert::true($acl->isAllowed(null, null, 'somePrivilege'));

// unless the permission is removed, 4.0 then has nothing to return to
Assert::error(
	fn() => $acl->removeAllow(),
	E_USER_DEPRECATED,
	'Everything stays allowed when the condition of deny() is not met, nette/security 4.0 will deny it after removeAllow().%a%',
);
Assert::true($acl->isAllowed(null, null, 'somePrivilege'));
$acl->removeAllow();
