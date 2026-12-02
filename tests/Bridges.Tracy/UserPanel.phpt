<?php declare(strict_types=1);

/**
 * Test: UserPanel lists the decisions made during the request
 */

use Nette\Bridges\SecurityTracy\UserPanel;
use Nette\Security\{IIdentity, MemoryStorage, Principal, User, UserStorage, Vote, Voter};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


enum Access
{
	case Reports;
}


class ReportVoter implements Voter
{
	public function vote(Principal $principal, mixed $resource, string|UnitEnum|null $privilege): Vote
	{
		return $resource === Access::Reports ? Vote::Allow : Vote::Abstain;
	}
}


$user = new User(new MemoryStorage, null, new ReportVoter);
$panel = new UserPanel($user);
Assert::null($panel->getPanel()); // no session and nothing decided yet

$user->isAllowed(Access::Reports);
$user->isAllowed(Access::Reports);
$user->isAllowed('artcle', 'view');

$html = (string) $panel->getPanel();
Assert::contains('Access::Reports', $html);
Assert::contains('ReportVoter: Allow', $html);
Assert::match('%A%<td>2</td>%A%', $html);
Assert::contains('&apos;artcle&apos;', $html);
Assert::contains('<td>allowed</td>', $html);
Assert::contains('<td>not allowed</td>', $html);
Assert::notNull($panel->getTab());


test('decision about somebody else does not read the login state', function () {
	$storage = new class implements UserStorage {
		public int $reads = 0;


		public function saveAuthentication(IIdentity $identity): void
		{
		}


		public function clearAuthentication(bool $clearIdentity): void
		{
		}


		public function getState(): array
		{
			$this->reads++;
			return [false, null, null];
		}


		public function setExpiration(?string $expire, bool $clearIdentity): void
		{
		}
	};
	$user = new User($storage, null, new ReportVoter);
	$panel = new UserPanel($user);
	$user->createPrincipal(null)->isAllowed(Access::Reports);

	Assert::contains('Session is closed', $panel->getTab());
	$html = $panel->getPanel();
	Assert::contains('Session is closed', $html);
	Assert::contains('ReportVoter: Allow', $html);
	Assert::notContains('no identity', $html);
	Assert::same(0, $storage->reads);
});
