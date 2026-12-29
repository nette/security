<?php declare(strict_types=1);

/**
 * Test: Nette\Security\Permission Ensures that removing the default rule keeps the opposite rules for some privileges.
 */

use Nette\Security\{Permission, Principal, Vote};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


test('removeAllow() keeps what is denied', function () {
	$acl = new Permission;
	$acl->addRole('guest');
	$acl->allow();
	$acl->allow(null, null, 'view');
	$acl->deny(null, null, 'edit');
	$acl->removeAllow();

	$guest = new Principal(null);
	Assert::same(Vote::Forbid, $acl->vote($guest, null, 'edit'));
	Assert::same(Vote::Abstain, $acl->vote($guest, null, 'view'));
	Assert::same(Vote::Abstain, $acl->vote($guest, null, 'other'));
});


test('removeDeny() keeps what is allowed', function () {
	$acl = new Permission;
	$acl->allow(null, null, 'view');
	$acl->removeDeny();
	Assert::true($acl->isAllowed(null, null, 'view'));
	Assert::false($acl->isAllowed(null, null, 'edit'));
});
