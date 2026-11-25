<?php declare(strict_types=1);

/**
 * Test: Nette\Security\Permission A rule of a role takes precedence over the rules it inherits.
 */

use Nette\Security\{Permission, Principal, Vote};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


function createAcl(): Permission
{
	$acl = new Permission;
	$acl->addRole('guest');
	$acl->addRole('client', 'guest');
	$acl->addRole('admin', 'client');
	$acl->addResource('article');
	$acl->addResource('perex', 'article');
	return $acl;
}


test('a deny on all resources overrides an inherited allow on a particular one', function () {
	$acl = createAcl();
	$acl->allow('client', 'article', 'add');
	$acl->deny('admin');
	Assert::false($acl->isAllowed('admin', 'article', 'add'));
	Assert::true($acl->isAllowed('client', 'article', 'add'));
	Assert::same(Vote::Forbid, $acl->vote(new Principal(null, ['admin']), 'article', 'add'));
});


test('a deny of one privilege leaves the other inherited ones', function () {
	$acl = createAcl();
	$acl->allow('client', 'article');
	$acl->deny('admin', null, 'edit');
	Assert::false($acl->isAllowed('admin', 'article', 'edit'));
	Assert::true($acl->isAllowed('admin', 'article', 'view'));
	Assert::false($acl->isAllowed('admin', 'article'));
});


test('a deny on the parent resource overrides an inherited allow on its child', function () {
	$acl = createAcl();
	$acl->allow('client', 'perex');
	$acl->deny('admin', 'article');
	Assert::false($acl->isAllowed('admin', 'perex', 'view'));
});


test('an allow overrides an inherited deny as well', function () {
	$acl = createAcl();
	$acl->deny('guest', 'article');
	$acl->allow('admin');
	Assert::true($acl->isAllowed('admin', 'article', 'view'));
	Assert::true($acl->isAllowed('admin', 'article'));
	Assert::false($acl->isAllowed('client', 'article', 'view'));
});


test('a role inherits where it has no rule of its own', function () {
	$acl = createAcl();
	$acl->allow('client', 'article', 'view');
	$acl->deny('admin', 'article', 'edit');
	Assert::true($acl->isAllowed('admin', 'article', 'view'));
});


test('for one role, the more specific resource decides in any order of the rules', function () {
	$acl = createAcl();
	$acl->allow('admin', 'article', 'add');
	$acl->deny('admin', null, 'add');
	Assert::true($acl->isAllowed('admin', 'article', 'add'));

	$acl = createAcl();
	$acl->deny('admin', 'article');
	$acl->allow('admin');
	Assert::false($acl->isAllowed('admin', 'perex', 'add'));
});


test('a rule for all roles decides on a more specific resource only', function () {
	$acl = createAcl();
	$acl->allow('admin');
	$acl->deny(null, 'article');
	Assert::false($acl->isAllowed('admin', 'article', 'view'));
	Assert::false($acl->isAllowed('admin', 'perex', 'view'));
	Assert::true($acl->isAllowed('admin', null, 'view'));

	$acl->allow('client', 'article', 'view');
	Assert::false($acl->isAllowed('admin', 'article', 'view')); // the role's own rule is for all resources
	Assert::true($acl->isAllowed('client', 'article', 'view'));
});


test('a parent overrides the ancestor it shares with a parent of higher weight', function () {
	$acl = new Permission;
	$acl->addRole('guest');
	$acl->addRole('editor', 'guest');
	$acl->addRole('marketing', 'guest');
	$acl->addRole('john', ['editor', 'marketing']);
	$acl->addResource('article');

	$acl->allow('guest', null, 'view');
	$acl->deny('editor', 'article', 'view');
	Assert::false($acl->isAllowed('john', 'article', 'view'));

	$acl->allow('marketing', null, 'view');
	Assert::true($acl->isAllowed('john', 'article', 'view'));
});


test('a rule whose assertion fails does not override the inherited one', function () {
	$acl = createAcl();
	$acl->allow('client', 'article');
	$acl->deny('admin', null, null, fn() => false);
	Assert::true($acl->isAllowed('admin', 'article', 'view'));
});


test('all privileges are allowed only when each of them is', function () {
	$acl = createAcl();
	$acl->allow('client', 'article');
	$acl->allow('admin', null, 'edit');
	$acl->deny(null, 'article', 'edit');
	Assert::false($acl->isAllowed('admin', 'article', 'edit'));
	Assert::true($acl->isAllowed('admin', 'article', 'view'));
	Assert::false($acl->isAllowed('admin', 'article'));
	Assert::false($acl->isAllowed('admin', 'perex')); // also on a descendant of the resource

	$acl->allow('admin', 'article', 'edit'); // overrides the rule for all roles
	Assert::true($acl->isAllowed('admin', 'article'));
});


test('all privileges are not allowed by a rule that does not cover them', function () {
	$acl = createAcl();
	$acl->deny('client', 'article');
	$acl->deny('admin', null, 'edit');
	$acl->allow(null, 'article');
	Assert::true($acl->isAllowed('admin', 'article', 'edit'));
	Assert::false($acl->isAllowed('admin', 'article', 'view'));
	Assert::false($acl->isAllowed('admin', 'article'));
});


test('all privileges depend on the assertion of the rule for one of them', function () {
	$acl = createAcl();
	$denied = true;
	$acl->allow('client', 'article');
	$acl->allow('admin', null, 'edit');
	$acl->deny(null, 'article', 'edit', function () use (&$denied) { return $denied; });
	Assert::false($acl->isAllowed('admin', 'article'));

	$denied = false;
	Assert::true($acl->isAllowed('admin', 'article'));
});


test('assertion is evaluated once for all privileges', function () {
	$acl = createAcl();
	$count = 0;
	$acl->allow('admin', 'article', null, function () use (&$count) {
		$count++;
		return true;
	});
	$acl->allow('client', 'article', ['view', 'add', 'edit']);
	Assert::true($acl->isAllowed('admin', 'article'));
	Assert::same(1, $count);
});


test('a role without rules of its own follows one of its parents', function () {
	$acl = new Permission;
	$acl->addRole('member');
	$acl->addRole('restricted');
	$acl->addRole('trainee', ['member', 'restricted']);
	$acl->addRole('intern', 'restricted');
	$acl->addRole('helper', ['intern', 'trainee']);
	$acl->addResource('comment');
	$acl->allow('member', 'comment', 'add');
	$acl->deny('restricted', 'comment', 'add');
	Assert::false($acl->isAllowed('trainee', 'comment', 'add')); // the parent added last has the highest weight
	Assert::false($acl->isAllowed('intern', 'comment', 'add'));
	Assert::false($acl->isAllowed('helper', 'comment', 'add'));

	$acl->removeRole('trainee');
	$acl->addRole('trainee', ['restricted', 'member']);
	$acl->addRole('assistant', ['intern', 'trainee']);
	Assert::true($acl->isAllowed('trainee', 'comment', 'add'));
	Assert::true($acl->isAllowed('assistant', 'comment', 'add'));
	Assert::false($acl->isAllowed('helper', 'comment', 'add')); // intern only
});


test('removed roles have no say', function () {
	$acl = new Permission;
	$acl->addRole('guest');
	$acl->addRole('admin', 'guest');
	$acl->allow('guest');
	Assert::true($acl->isAllowed('admin'));

	$acl->removeAllRoles();
	$acl->addRole('guest');
	$acl->addRole('admin'); // does not inherit from guest now
	$acl->allow('guest');
	Assert::false($acl->isAllowed('admin'));
});


test('parents whose orders contradict each other', function () {
	$acl = new Permission;
	$acl->addRole('a');
	$acl->addRole('b');
	$acl->addRole('ab', ['a', 'b']);
	$acl->addRole('ba', ['b', 'a']);
	$acl->addRole('both', ['ab', 'ba']);
	$acl->allow('a');
	$acl->deny('b');
	Assert::false($acl->isAllowed('ab'));
	Assert::true($acl->isAllowed('ba'));
	Assert::true($acl->isAllowed('both')); // ba has a higher weight
});
