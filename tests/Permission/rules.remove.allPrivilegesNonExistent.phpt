<?php declare(strict_types=1);

/**
 * Test: Nette\Security\Permission Ensures that removing non-existent rule for all privileges does nothing.
 */

use Nette\Security\Permission;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


$acl = new Permission;
$acl->addRole('guest');
$acl->addResource('article');
$acl->allow('guest', 'article', 'view');
$acl->removeAllow('guest', 'article');
$acl->removeDeny('guest', 'article');
Assert::true($acl->isAllowed('guest', 'article', 'view'));
