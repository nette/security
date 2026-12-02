<?php declare(strict_types=1);

/**
 * Test: UserPanel shows the identity of a logged-in user
 */

use Nette\Bridges\SecurityTracy\UserPanel;
use Nette\Security\{MemoryStorage, Principal, SimpleIdentity, User, Vote, Voter};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


class NoVoter implements Voter
{
	public function vote(Principal $principal, mixed $resource, string|UnitEnum|null $privilege): Vote
	{
		return Vote::Abstain;
	}
}


$user = new User(new MemoryStorage, null, new NoVoter);
$panel = new UserPanel($user);
$user->isAllowed('article'); // the panel is shown without a session once something is decided

$html = (string) $panel->getPanel();
Assert::contains('Unlogged', $html);
Assert::contains('<p>no identity</p>', $html);

$user->login(new SimpleIdentity('john'));
$html = (string) $panel->getPanel();
Assert::contains('Logged in', $html);
Assert::contains('data-tracy-dump', $html);
